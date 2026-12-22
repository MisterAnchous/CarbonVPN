using System.ComponentModel;
using CarbonVPN.Protection;

namespace CarbonVPN.Guard;

internal interface IGuardMaintenanceOps
{
    bool ServiceKeyExists();
    bool IsRegisteredWithTrustedImage();
    void EnsureProtectedWorkDir();
    void ConfigureService(params string[] args);
    void DisableFailureRecovery();
    void RestoreFailureRecovery();
    void StartServiceAndVerifyRunning();
    void StopServiceAndVerifyExited();
    bool DeleteServiceIfPresent();
    bool IsWfpBaselineInstalled();
    bool IsGuardRequested();
    void SetWfpBaseline(bool enabled);
    void WriteWfpGuardState(bool enabled);
    void TryCleanupWorkDir(bool removeDirectory);
}

/// <summary>
/// Idempotent, fail-closed maintenance orchestration for CarbonVPNGuard.
/// Never suppresses service stop errors or removes WFP/SCM objects while the service host is still alive.
/// </summary>
internal sealed class GuardMaintenance(IGuardMaintenanceOps ops)
{
    private const int ErrorServiceDoesNotExist = 1060;

    internal void InstallService()
    {
        ops.EnsureProtectedWorkDir();
        bool created = EnsureServiceRegistered();
        try
        {
            ops.WriteWfpGuardState(ops.IsWfpBaselineInstalled() || ops.IsGuardRequested());
            ops.StartServiceAndVerifyRunning();
        }
        catch
        {
            if (created)
            {
                RollbackNewlyCreatedService();
            }
            throw;
        }
    }

    internal void EnableGuard()
    {
        ops.EnsureProtectedWorkDir();
        bool originalWfp = ops.IsWfpBaselineInstalled() || ops.IsGuardRequested();
        bool created = EnsureServiceRegistered();
        try
        {
            if (!created)
            {
                ops.StopServiceAndVerifyExited();
            }

            ops.SetWfpBaseline(true);
            ops.WriteWfpGuardState(true);
            ops.StartServiceAndVerifyRunning();
        }
        catch
        {
            // A first activation that failed must not strand the user offline.
            // Never undo a pre-existing, deliberately enabled protection.
            if (!originalWfp)
            {
                ops.DisableFailureRecovery();
                RunWithRecoveryDisabled(() =>
                {
                    ops.StopServiceAndVerifyExited();
                    RemoveBaseline(registered: true);
                    if (created) ops.DeleteServiceIfPresent();
                });
                if (!created) ResumeService();
            }
            throw;
        }
    }

    internal void DisableGuardKeepService()
    {
        bool registered = ops.IsRegisteredWithTrustedImage();
        if (registered)
        {
            ops.StopServiceAndVerifyExited();
        }

        try
        {
            RemoveBaseline(registered);
        }
        finally
        {
            if (registered)
            {
                ops.StartServiceAndVerifyRunning();
            }
        }
    }

    internal void PrepareUpdate()
    {
        if (!ops.IsRegisteredWithTrustedImage())
        {
            return;
        }

        // Prevent SCM crash-recovery restart while the installer replaces binaries.
        ops.DisableFailureRecovery();
        RunWithRecoveryDisabled(ops.StopServiceAndVerifyExited);
    }

    internal void ResumeService()
    {
        if (!ops.IsRegisteredWithTrustedImage())
        {
            return;
        }

        ops.RestoreFailureRecovery();
        ops.StartServiceAndVerifyRunning();
    }

    internal void TearDownAll(bool removeWorkRoot)
    {
        bool exists = ops.ServiceKeyExists();
        if (exists)
        {
            // Disable SCM auto-restart first so stopping the service cannot race with crash recovery.
            try
            {
                ops.DisableFailureRecovery();
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorServiceDoesNotExist)
            {
                exists = false;
            }
        }

        if (exists)
        {
            // Never swallow stop failures: removing WFP objects or deleting the service while the
            // Session 0 host is still alive risks FWP_E_IN_USE, locked files, or DELETE_PENDING.
            RunWithRecoveryDisabled(() =>
            {
                ops.StopServiceAndVerifyExited();
                RemoveBaseline(registered: true);
                ops.DeleteServiceIfPresent();
            });
        }
        else
        {
            RemoveBaseline(registered: false);
        }

        ops.TryCleanupWorkDir(removeWorkRoot);
    }

    private void RunWithRecoveryDisabled(Action operation)
    {
        try
        {
            operation();
        }
        catch (Exception failure)
        {
            // The updater won't resume a failed preparation. Do not leave a surviving
            // trusted service without SCM recovery, or start it while its state is unknown.
            try
            {
                if (ops.IsRegisteredWithTrustedImage()) ops.RestoreFailureRecovery();
            }
            catch (Exception recoveryFailure)
            {
                throw new AggregateException(failure, recoveryFailure);
            }
            throw;
        }
    }

    private bool EnsureServiceRegistered()
    {
        if (ops.IsRegisteredWithTrustedImage())
        {
            ops.ConfigureService("config", GuardProtocol.Service, "binPath=", GuardProtocol.ServiceImagePath,
                "start=", "auto", "depend=", "BFE", "DisplayName=", "CarbonVPN Service");
            ops.RestoreFailureRecovery();
            return false;
        }

        ops.ConfigureService("create", GuardProtocol.Service, "binPath=", GuardProtocol.ServiceImagePath,
            "start=", "auto", "depend=", "BFE", "DisplayName=", "CarbonVPN Service");
        ops.ConfigureService("description", GuardProtocol.Service,
            "Manages CarbonVPN TUN core and optional WFP kill-switch protection without requiring UI administrator rights.");
        ops.RestoreFailureRecovery();
        return true;
    }

    private void RemoveBaseline(bool registered)
    {
        // Clear registry opt-in first. If removal fails or Windows shuts down in between,
        // the surviving WFP provider still takes precedence on next start.
        if (registered)
        {
            ops.WriteWfpGuardState(false);
        }

        try
        {
            ops.SetWfpBaseline(false);
        }
        catch
        {
            if (registered)
            {
                ops.WriteWfpGuardState(ops.IsWfpBaselineInstalled());
            }
            throw;
        }
    }

    private void RollbackNewlyCreatedService()
    {
        try
        {
            ops.DisableFailureRecovery();
        }
        catch
        {
            // Best-effort during rollback of a newly created service.
        }

        ops.StopServiceAndVerifyExited();
        ops.DeleteServiceIfPresent();
    }
}
