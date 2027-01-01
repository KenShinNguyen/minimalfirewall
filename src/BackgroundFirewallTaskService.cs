using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall
{
    // Helper Definitions 
    public readonly struct TaskResult
    {
        public bool RequiresCacheInvalidation { get; }
        public bool RequiresWildcardRefresh { get; }

        public TaskResult(bool cache, bool wildcard)
        {
            RequiresCacheInvalidation = cache;
            RequiresWildcardRefresh = wildcard;
        }

        public static TaskResult None => new(false, false);
        public static TaskResult CacheOnly => new(true, false);
        public static TaskResult WildcardOnly => new(false, true);
    }

    public interface IFirewallTaskHandler
    {
        Task<TaskResult> HandleAsync(object payload);
    }

    // The Main Service Class
    public class BackgroundFirewallTaskService : IDisposable
    {
        private volatile bool _isDisposed = false;
        private readonly BlockingCollection<FirewallTask> _taskQueue = [];
        private readonly Task _worker;
        private readonly CancellationTokenSource _cancellationTokenSource = new();
        private readonly CancellationToken _shutdownToken;

        // Dependencies
        private readonly FirewallActionsService _actionsService;
        private readonly UserActivityLogger _activityLogger;
        private readonly WildcardRuleService _wildcardRuleService;
        private readonly FirewallDataService _dataService;
        private readonly IAppLogger _appLogger;

        private readonly Dictionary<FirewallTaskType, IFirewallTaskHandler> _handlers;

        // Idle signaling: callers can await WhenIdleAsync() to know when the queue is fully drained.
        // _outstandingWork = (queued tasks) + (tasks currently being processed). Incremented in
        // EnqueueTask before Add, decremented in RunTaskLogicAsync.finally. Single atomic counter
        // avoids the race that would exist between BlockingCollection.Count and a separate
        // "processing" flag during the window between Take() returning and the handler starting.
        private const int ShutdownDrainTimeoutMs = 5000;
        private int _outstandingWork;
        private string? _lastOperationFailure;
        private readonly object _idleLock = new();
        private readonly List<TaskCompletionSource> _idleWaiters = [];

        public event Action<int>? QueueCountChanged;
        public event Action<string>? StatusChanged;
        public event Action? WildcardRulesChanged;
        /// <summary>A change the user asked for failed. Raised on the worker thread: do not block in it.</summary>
        internal event Action<string>? UserChangeFailed;

        public BackgroundFirewallTaskService(
            FirewallActionsService actionsService,
            UserActivityLogger activityLogger,
            WildcardRuleService wildcardRuleService,
            FirewallDataService dataService,
            IAppLogger? appLogger = null)
        {
            _actionsService = actionsService;
            _activityLogger = activityLogger;
            _wildcardRuleService = wildcardRuleService;
            _dataService = dataService;
            _appLogger = appLogger ?? AppLog.Current;

            _handlers = RegisterHandlers();

            _shutdownToken = _cancellationTokenSource.Token;
            _worker = Task.Run(ProcessQueueAsync, _cancellationTokenSource.Token);
        }

        /// <summary>Applies a wildcard on the queue. Returns whether all its firewall rules were created.</summary>
        internal Task<bool> ApplyWildcardMatchAsync(ApplyWildcardMatchPayload payload) =>
            EnqueueAndWaitAsync(FirewallTaskType.ApplyWildcardMatch, payload, "Applying wildcard match...");

        internal async Task<bool> EnqueueAndWaitAsync(FirewallTaskType type, object payload, string description, bool reportFailure = false)
        {
            var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            EnqueueTask(new FirewallTask(type, payload, description)
            {
                Completion = completion,
                ReportFailure = reportFailure
            });

            try
            {
                return await completion.Task.WaitAsync(_shutdownToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // The app is closing and the queue was abandoned.
                return false;
            }
        }

        public void EnqueueTask(FirewallTask task)
        {
            // IsAddingCompleted itself throws if Dispose() raced ahead; rely on catches.
            if (_isDisposed)
            {
                task.Completion?.TrySetResult(false);
                return;
            }

            Interlocked.Increment(ref _outstandingWork);
            bool added = false;
            try
            {
                _taskQueue.Add(task);
                added = true;
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }

            if (!added)
            {
                task.Completion?.TrySetResult(false);
                Interlocked.Decrement(ref _outstandingWork);
                SignalIdleIfQuiescent();
                return;
            }

            // Count post-Add can throw if Dispose() raced; task is genuinely queued
            // either way, so don't unwind the increment.
            try { SafeInvoke(QueueCountChanged, _taskQueue.Count, nameof(QueueCountChanged)); }
            catch (ObjectDisposedException) { }
        }

        private async Task ProcessQueueAsync()
        {
            try
            {
                while (!_cancellationTokenSource.IsCancellationRequested)
                {
                    FirewallTask? task = null;

                    // 1. Smart Waiting Logic:
                    // If queue is empty, we wait UP TO 1500ms for a new item.
                    // If an item arrives, TryTake returns true immediately (no lag).
                    // If 1500ms passes, it returns false, and we update status to "Ready".
                    if (SafeQueueCount() == 0)
                    {
                        if (!_taskQueue.TryTake(out task, 1500, _cancellationTokenSource.Token))
                        {
                            // Timed out => No tasks came in for 1.5s. Safe to set Ready.
                            SafeInvoke(StatusChanged, "Ready", nameof(StatusChanged));

                            // Now block indefinitely until work actually arrives
                            task = _taskQueue.Take(_cancellationTokenSource.Token);
                        }
                    }
                    else
                    {
                        // Queue has items, grab the next one immediately
                        task = _taskQueue.Take(_cancellationTokenSource.Token);
                    }

                    // 2. Process the task
                    if (task != null)
                    {
                        await RunTaskLogicAsync(task);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Graceful shutdown via cancellation token.
            }
            catch (ObjectDisposedException)
            {
                // Catastrophic-shutdown path: queue disposed while worker still running.
                // Must precede InvalidOperationException (it's a subclass).
            }
            catch (InvalidOperationException)
            {
                // Graceful shutdown via CompleteAdding() once queue is drained.
            }
        }

        private async Task RunTaskLogicAsync(FirewallTask task)
        {
            SafeInvoke(StatusChanged, task.Description, nameof(StatusChanged));
            TaskResult result = TaskResult.None;
            bool succeeded = false;

            try
            {
                if (_handlers.TryGetValue(task.TaskType, out var handler))
                {
                    result = await handler.HandleAsync(task.Payload);
                    succeeded = true;
                }
                else
                {
                    _activityLogger.LogDebug($"[Warning] No handler registered for task type: {task.TaskType}");
                }
            }
            catch (OperationCanceledException)
            {
                throw; // Allow main loop to catch this
            }
            catch (COMException comEx)
            {
                _activityLogger.LogException($"BackgroundTask-{task.TaskType}-COM", comEx);
                RecordOperationFailure(task, comEx);
                result = TaskResult.CacheOnly;
            }
            catch (InvalidComObjectException invComEx)
            {
                _activityLogger.LogException($"BackgroundTask-{task.TaskType}-InvalidCOM", invComEx);
                RecordOperationFailure(task, invComEx);
            }
            catch (Exception ex)
            {
                _activityLogger.LogException($"BackgroundTask-{task.TaskType}", ex);
                RecordOperationFailure(task, ex);

                // A failed mutation may have changed and then restored rules: refresh the cache.
                result = TaskResult.CacheOnly;
            }
            finally
            {
                // Read once via SafeQueueCount so a post-Dispose race doesn't skip
                // the decrement / idle signal at the bottom of this finally.
                int queueCount = SafeQueueCount();

                if (result.RequiresCacheInvalidation && queueCount == 0)
                {
                    _dataService.InvalidateRuleCache();
                    _activityLogger.LogDebug($"[Cache] Invalidated MFW Rules cache after task batch completed.");
                }

                if (result.RequiresWildcardRefresh || task.TaskType == FirewallTaskType.SaveAndApplyWildcardMatch)
                {
                    SafeInvoke(WildcardRulesChanged, nameof(WildcardRulesChanged));
                }

                SafeInvoke(QueueCountChanged, queueCount, nameof(QueueCountChanged));
                Interlocked.Decrement(ref _outstandingWork);
                SignalIdleIfQuiescent();
                task.Completion?.TrySetResult(succeeded);
            }
        }

        /// <summary>
        /// Returns and clears the message of the most recent task that failed, or null when
        /// none failed since the last call. Pair with <see cref="WhenIdleAsync"/> to report the
        /// outcome of a task the user is waiting for.
        /// </summary>
        public string? TakeLastOperationFailure() =>
            Interlocked.Exchange(ref _lastOperationFailure, null);

        private void RecordOperationFailure(FirewallTask task, Exception exception)
        {
            string message = string.IsNullOrWhiteSpace(task.Description)
                ? exception.Message
                : $"{task.Description}: {exception.Message}";
            Volatile.Write(ref _lastOperationFailure, message);
            if (task.ReportFailure)
            {
                SafeInvoke(UserChangeFailed, message, nameof(UserChangeFailed));
            }
        }

        public Task WhenIdleAsync()
        {
            if (Volatile.Read(ref _outstandingWork) == 0)
            {
                return Task.CompletedTask;
            }

            lock (_idleLock)
            {
                if (Volatile.Read(ref _outstandingWork) == 0)
                {
                    return Task.CompletedTask;
                }

                var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _idleWaiters.Add(tcs);
                return tcs.Task;
            }
        }

        private void SignalIdleIfQuiescent()
        {
            if (Volatile.Read(ref _outstandingWork) != 0)
            {
                return;
            }

            List<TaskCompletionSource> toSignal;
            lock (_idleLock)
            {
                if (Volatile.Read(ref _outstandingWork) != 0)
                {
                    return;
                }

                if (_idleWaiters.Count == 0)
                {
                    return;
                }

                toSignal = new List<TaskCompletionSource>(_idleWaiters);
                _idleWaiters.Clear();
            }
            foreach (var tcs in toSignal)
            {
                tcs.TrySetResult();
            }
        }

        // A faulty UI/event subscriber must not kill the worker, but it must leave
        // an observable diagnostic instead of disappearing into an empty catch.
        private void SafeInvoke(Action? action, string callbackName)
        {
            try
            {
                action?.Invoke();
            }
            catch (Exception ex)
            {
                LogCallbackFailure(callbackName, ex);
            }
        }

        private void SafeInvoke<T>(Action<T>? action, T param, string callbackName)
        {
            try
            {
                action?.Invoke(param);
            }
            catch (Exception ex)
            {
                LogCallbackFailure(callbackName, ex);
            }
        }

        private void LogCallbackFailure(string callbackName, Exception exception)
        {
            try
            {
                _appLogger.Error(
                    nameof(BackgroundFirewallTaskService),
                    $"{callbackName} subscriber failed.",
                    exception,
                    SafeAsyncRunner.CreateErrorId());
            }
            catch (Exception loggingException)
            {
                try
                {
                    AppLog.Report(
                        $"[BackgroundFirewallTaskService] Failed to log {callbackName} subscriber error: {loggingException}");
                }
                catch
                {
                    // The callback failure must remain contained even if diagnostics are unavailable.
                }
            }
        }

        private int SafeQueueCount()
        {
            try { return _taskQueue.Count; }
            catch (ObjectDisposedException) { return 0; }
        }

        private void SaveNewWildcard(WildcardRule rule)
        {
            if (!_wildcardRuleService.AddRule(rule))
                throw new InvalidOperationException("Another wildcard already covers this folder and program.");
        }

        // Map the TaskType enum 
        private Dictionary<FirewallTaskType, IFirewallTaskHandler> RegisterHandlers()
        {
            var map = new Dictionary<FirewallTaskType, IFirewallTaskHandler>
            {
                // Standard Rule Handlers 
                [FirewallTaskType.ApplyApplicationRule] = new ActionHandler<ApplyApplicationRulePayload>(
                p => _actionsService.ApplyApplicationRuleChange(p.AppPaths, p.Action, p.WildcardSourcePath, p.AutoAllowedPublisher), TaskResult.CacheOnly),
                [FirewallTaskType.ApplyServiceRule] = new ActionHandler<ApplyServiceRulePayload>(
                p => _actionsService.ApplyServiceRuleChange(p.ServiceName, p.Action, p.AppPath), TaskResult.CacheOnly),
                [FirewallTaskType.ApplyUwpRule] = new ActionHandler<ApplyUwpRulePayload>(
                p => _actionsService.ApplyUwpRuleChange(p.UwpApps, p.Action), TaskResult.CacheOnly),
                [FirewallTaskType.CreateAdvancedRule] = new ActionHandler<CreateAdvancedRulePayload>(
                p => _actionsService.CreateAdvancedRule(p.ViewModel, p.InterfaceTypes, p.IcmpTypesAndCodes), TaskResult.CacheOnly),
                [FirewallTaskType.ReplaceAdvancedRules] = new ActionHandler<ReplaceAdvancedRulesPayload>(
                p => _actionsService.ReplaceAdvancedRules(p.Previous, p.Updated), TaskResult.CacheOnly),
                [FirewallTaskType.DeleteApplicationRules] = new ActionHandler<DeleteRulesPayload>(
                p => _actionsService.DeleteApplicationRules(p.RuleIdentifiers), TaskResult.CacheOnly),
                [FirewallTaskType.DeleteAllApplicationRules] = new ActionHandler<DeleteAllApplicationRulesPayload>(
                p => _actionsService.DeleteAllRulesForApplication(p.AppPath), TaskResult.CacheOnly),
                [FirewallTaskType.ReplaceApplicationRules] = new ActionHandler<ReplaceApplicationRulesPayload>(
                p => _actionsService.ReplaceApplicationRules(p.AppPath, p.Directions, p.Action), TaskResult.CacheOnly),
                [FirewallTaskType.DeleteSelectedRule] = new ActionHandler<DeleteSelectedRulePayload>(
                p => _actionsService.DeleteSelectedRule(
                    p.Rule ?? throw new InvalidOperationException("The selected rule definition was missing.")),
                TaskResult.CacheOnly),
                [FirewallTaskType.DeleteUwpRules] = new ActionHandler<DeleteRulesPayload>(
                p => _actionsService.DeleteUwpRules(p.RuleIdentifiers), TaskResult.CacheOnly),
                [FirewallTaskType.DeleteAdvancedRules] = new ActionHandler<DeleteRulesPayload>(
                p => _actionsService.DeleteAdvancedRules(p.RuleIdentifiers), TaskResult.CacheOnly),
                [FirewallTaskType.ProcessPendingConnection] = new ActionHandler<ProcessPendingConnectionPayload>(
               p => _actionsService.ProcessPendingConnection(p.PendingConnection, p.Decision, p.Duration, p.TrustPublisher), TaskResult.CacheOnly),
                [FirewallTaskType.DeleteForeignRule] = new ActionHandler<ForeignRuleChangePayload>(
                p => _actionsService.DeleteForeignRule(p.Change), TaskResult.CacheOnly),

                [FirewallTaskType.DisableForeignRule] = new ActionHandler<ForeignRuleChangePayload>(
                p => _actionsService.DisableForeignRule(p.Change), TaskResult.CacheOnly),

                [FirewallTaskType.EnableForeignRule] = new ActionHandler<ForeignRuleChangePayload>(
                p => _actionsService.EnableForeignRule(p.Change), TaskResult.CacheOnly),


                [FirewallTaskType.SetGroupEnabledState] = new ActionHandler<SetGroupEnabledStatePayload>(
               p => _actionsService.SetGroupEnabledState(p.GroupName, p.IsEnabled), TaskResult.CacheOnly),
                [FirewallTaskType.DeleteGroup] = new AsyncActionHandler<string>(
                async p => await _actionsService.DeleteGroupAsync(p), TaskResult.CacheOnly),
                [FirewallTaskType.AcceptForeignRule] = new ActionHandler<ForeignRuleChangePayload>(
                p => _actionsService.AcceptForeignRule(p.Change), TaskResult.None),
                [FirewallTaskType.AcceptAllForeignRules] = new ActionHandler<AllForeignRuleChangesPayload>(
                p => _actionsService.AcceptAllForeignRules(p.Changes), TaskResult.None),
                [FirewallTaskType.AddWildcardRule] = new ActionHandler<WildcardRule>(
                p => SaveNewWildcard(p), TaskResult.WildcardOnly),
                [FirewallTaskType.SaveAndApplyWildcardMatch] = new ActionHandler<ApplyWildcardMatchPayload>(
                    p =>
                    {
                        SaveNewWildcard(p.Rule);
                        _actionsService.ApplyWildcardMatch(p.AppPath, p.ServiceName, p.Rule, p.ServicesConfirmed);
                    }, new TaskResult(true, true)),
                [FirewallTaskType.ApplyWildcardMatch] = new ActionHandler<ApplyWildcardMatchPayload>(
                p => _actionsService.ApplyWildcardMatch(p.AppPath, p.ServiceName, p.Rule, p.ServicesConfirmed), TaskResult.CacheOnly),
                [FirewallTaskType.UpdateWildcardRule] = new ActionHandler<UpdateWildcardRulePayload>(
                p =>
                    {
                        if (!_actionsService.UpdateWildcardRule(p.OldRule, p.NewRule))
                            throw new InvalidOperationException("The definition has changed or its new target is already in use.");
                    }, new TaskResult(true, true)),
                [FirewallTaskType.RemoveWildcardRule] = new ActionHandler<DeleteWildcardRulePayload>(
                p => _actionsService.RemoveWildcardRule(p.Wildcard), new TaskResult(true, true)),
                [FirewallTaskType.DeleteWildcardRules] = new ActionHandler<DeleteWildcardRulePayload>(
                p => _actionsService.DeleteRulesForWildcard(p.Wildcard), TaskResult.CacheOnly),
                [FirewallTaskType.RemoveWildcardDefinitionOnly] = new ActionHandler<DeleteWildcardRulePayload>(
                p => _actionsService.RemoveWildcardDefinitionOnly(p.Wildcard), TaskResult.WildcardOnly),
                [FirewallTaskType.DeleteAllMfwRules] = new ActionHandler<object>(
                _ => _actionsService.DeleteAllMfwRules(), TaskResult.CacheOnly),
                [FirewallTaskType.ImportRules] = new ActionHandler<ImportRulesPayload>(
                    p => _actionsService.ApplyImport(p), new TaskResult(true, true))
            };
            return map;
        }

        public void Dispose()
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;

            try
            {
                _taskQueue.CompleteAdding();
            }
            catch (ObjectDisposedException) { /* Already disposed */ }

            // Allow worker to drain remaining queued mutations so user-initiated rule
            // changes are not abandoned on app exit. Force-cancel only if drain stalls.
            bool drained;
            try
            {
                drained = _worker.Wait(ShutdownDrainTimeoutMs);
            }
            catch (AggregateException ex)
            {
                LogCallbackFailure("Dispose.WorkerWait", ex);
                drained = true;
            }
            catch (Exception ex)
            {
                LogCallbackFailure("Dispose.WorkerWait", ex);
                drained = true;
            }

            if (!drained)
            {
                _cancellationTokenSource.Cancel();
                try
                {
                    _worker.Wait(2000);
                }
                catch (AggregateException ex)
                {
                    LogCallbackFailure("Dispose.CancellationWait", ex);
                }
                catch (Exception ex)
                {
                    LogCallbackFailure("Dispose.CancellationWait", ex);
                }
            }

            // Release any callers still awaiting WhenIdleAsync().
            lock (_idleLock)
            {
                foreach (var tcs in _idleWaiters)
                {
                    tcs.TrySetCanceled();
                }

                _idleWaiters.Clear();
            }

            _cancellationTokenSource.Dispose();
            _taskQueue.Dispose();
            GC.SuppressFinalize(this);
        }

        // Helper Classes
        public class ActionHandler<T> : IFirewallTaskHandler
        {
            private readonly Action<T> _action;
            private readonly TaskResult _result;

            public ActionHandler(Action<T> action, TaskResult result)
            {
                _action = action;
                _result = result;
            }

            public Task<TaskResult> HandleAsync(object payload)
            {
                // Simplified pattern matching works for both specific types and generic objects
                if (payload is T typedPayload)
                {
                    _action(typedPayload);
                    return Task.FromResult(_result);
                }

                return Task.FromResult(TaskResult.None);
            }
        }

        public class AsyncActionHandler<T> : IFirewallTaskHandler
        {
            private readonly Func<T, Task> _func;
            private readonly TaskResult _result;

            public AsyncActionHandler(Func<T, Task> func, TaskResult result)
            {
                _func = func;
                _result = result;
            }

            public async Task<TaskResult> HandleAsync(object payload)
            {
                if (payload is T typedPayload)
                {
                    await _func(typedPayload);
                    return _result;
                }
                return TaskResult.None;
            }
        }
    }
}
