import React, { useState } from 'react';
import { useI18n } from '../i18n';
import type { AppStateSnapshot } from '../types';

export interface DnsSettingsProps {
  onSetDnsSettings: (params: {
    dnsPreset?: string;
    customDnsServers?: string[];
    regionalDnsPreset?: string;
  }) => Promise<void> | void;
}

export function useDnsSettings(state: AppStateSnapshot, onSetDnsSettings: DnsSettingsProps['onSetDnsSettings']) {
  const { t } = useI18n();
  const savedDnsPreset = state.dnsPreset || 'auto';
  const savedCustomDnsText = (state.customDnsServers ?? []).join('\n');
  const [editingCustom, setEditingCustom] = useState(false);
  const selectedDnsPreset = editingCustom ? 'custom' : savedDnsPreset;
  const [customDnsText, setCustomDnsText] = useState(savedCustomDnsText);
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [dnsSaving, setDnsSaving] = useState(false);

  React.useEffect(() => {
    setCustomDnsText(savedCustomDnsText);
  }, [savedCustomDnsText]);

  const handleDnsPresetChange = async (nextPreset: string) => {
    setDnsError(null);
    if (nextPreset === 'custom') {
      setEditingCustom(true);
      return;
    }
    setDnsSaving(true);
    try {
      await onSetDnsSettings({ dnsPreset: nextPreset });
      setEditingCustom(false);
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : t('advanced.dnsApplyError'));
    } finally {
      setDnsSaving(false);
    }
  };

  const handleSaveCustomDns = async () => {
    const entries = customDnsText
      .split(/[\r\n,;]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (entries.length === 0) {
      setDnsError(t('advanced.customDnsEmptyError'));
      return;
    }
    setDnsError(null);
    setDnsSaving(true);
    try {
      await onSetDnsSettings({ dnsPreset: 'custom', customDnsServers: entries });
      setEditingCustom(false);
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : t('advanced.dnsSaveError'));
    } finally {
      setDnsSaving(false);
    }
  };

  const restoreDnsDefaults = async () => {
    setDnsError(null);
    setDnsSaving(true);
    try {
      await onSetDnsSettings({ dnsPreset: 'auto', regionalDnsPreset: 'none' });
      setEditingCustom(false);
      setCustomDnsText(savedCustomDnsText);
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : t('advanced.dnsApplyError'));
    } finally { setDnsSaving(false); }
  };

  const handleRegionalDnsChange = async (nextRegional: string) => {
    setDnsError(null);
    setDnsSaving(true);
    try {
      await onSetDnsSettings({ regionalDnsPreset: nextRegional });
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : t('advanced.regionalDnsError'));
    } finally {
      setDnsSaving(false);
    }
  };

  return {
    savedDnsPreset, selectedDnsPreset, customDnsText, setCustomDnsText, dnsSaving, dnsError, setDnsError,
    handleDnsPresetChange, handleSaveCustomDns, handleRegionalDnsChange, restoreDnsDefaults,
  };
}

export type DnsSettings = ReturnType<typeof useDnsSettings>;
