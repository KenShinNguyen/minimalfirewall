using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class SafeAsyncRunnerTests
{
    [Fact]
    public async Task RunUi_WhenOperationThrows_LogsErrorWithErrorIdAndInvokesOnError()
    {
        var logger = new TestAppLogger();
        var completion = new TaskCompletionSource<(string Id, Exception Error)>(TaskCreationOptions.RunContinuationsAsynchronously);

        SafeAsyncRunner.RunUi(
            () => Task.FromException(new InvalidOperationException("boom")),
            logger,
            "Test",
            "Operation",
            (id, ex) => completion.TrySetResult((id, ex)));

        var result = await completion.Task.WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        Assert.StartsWith("ERR-", result.Id);
        Assert.Equal("boom", result.Error.Message);
        var entry = Assert.Single(logger.Errors);
        Assert.Equal(result.Id, entry.ErrorId);
    }

    [Fact]
    public async Task RunUi_WhenOperationCancelled_LogsDebugAndDoesNotInvokeOnError()
    {
        var logger = new TestAppLogger();
        bool called = false;
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        SafeAsyncRunner.RunUi(
            async () => { await Task.Yield(); throw new OperationCanceledException(); },
            logger,
            "Test",
            "Operation",
            (_, _) => called = true);

        // RunUi is fire-and-forget: wait for its log entry instead of a fixed 50 ms, which lost
        // the race on a busy CI runner.
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!logger.DebugSnapshot().Any(message => message.Contains("cancelled", StringComparison.OrdinalIgnoreCase)) &&
               DateTime.UtcNow < deadline)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        completed.TrySetResult();
        await completed.Task;
        Assert.False(called);
        Assert.Contains(logger.DebugSnapshot(), message => message.Contains("cancelled", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task RunBackground_WhenPreviousExecutionInFlight_SkipsOverlappingCallAndResetsFlagAfterCompletion()
    {
        var logger = new TestAppLogger();
        var gate = new AsyncRunGate();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int executions = 0;

        SafeAsyncRunner.RunBackground(
            async () => { Interlocked.Increment(ref executions); await release.Task; },
            logger, "Test", "Background", gate);

        await Task.Delay(50, TestContext.Current.CancellationToken);
        SafeAsyncRunner.RunBackground(
            () => { Interlocked.Increment(ref executions); return Task.CompletedTask; },
            logger, "Test", "Background", gate);

        Assert.Equal(1, executions);
        release.TrySetResult();
        // The gate is released on a continuation scheduled after release completes;
        // wait for it instead of assuming it runs within a fixed delay.
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken))
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            while (gate.IsInFlight && !timeout.IsCancellationRequested)
            {
                await Task.Delay(10, TestContext.Current.CancellationToken);
            }
        }
        Assert.False(gate.IsInFlight);

        SafeAsyncRunner.RunBackground(
            () => { Interlocked.Increment(ref executions); return Task.CompletedTask; },
            logger, "Test", "Background", gate);

        await Task.Delay(50, TestContext.Current.CancellationToken);
        Assert.Equal(2, executions);
    }

    private sealed class TestAppLogger : IAppLogger
    {
        public AppLogLevel MinimumLevel { get; set; } = AppLogLevel.Debug;
        public List<string> DebugMessages { get; } = [];

        public string[] DebugSnapshot()
        {
            lock (DebugMessages)
            {
                return DebugMessages.ToArray();
            }
        }
        public List<(string ErrorId, Exception Exception)> Errors { get; } = [];

        public void Log(AppLogLevel level, string category, string message, Exception? exception = null, string? errorId = null)
        {
            if (level == AppLogLevel.Debug) { lock (DebugMessages) { DebugMessages.Add(message); } }
            if (level == AppLogLevel.Error && exception is not null) Errors.Add((errorId ?? string.Empty, exception));
        }
    }
}
