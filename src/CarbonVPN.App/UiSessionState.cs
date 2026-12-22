using System.Text;
using System.Text.Json;
using System.Windows;
using CarbonVPN.Core.Services;

namespace CarbonVPN.App;

/// <summary>
/// Secret-free, in-memory UI view state preserved across deep-sleep window disposal and recreation.
/// Holds the active screen/tab, safe dashboard filter/scroll state, unfinished non-secret editor drafts
/// (TunnelModal), active modal deep-sleep blocker state, and last window placement.
/// Never persisted to disk (only window placement is persisted via UiPreferencesStore).
/// </summary>
internal sealed class UiSessionState
{
    private const int MaxTunnelDraftBytes = 64 * 1024;

    private static readonly HashSet<string> AllowedTabs = new(StringComparer.Ordinal)
    {
        "dashboard", "tunnels", "radar", "game", "vps", "settings"
    };

    private static readonly HashSet<string> AllowedMonitorTabs = new(StringComparer.Ordinal)
    {
        "connections", "statistics", "dns"
    };

    private readonly object _gate = new();

    private string _activeTab = "dashboard";
    private string _monitorTab = "connections";
    private int _settingsCategory;
    private string _dashboardSearch = string.Empty;
    private string _dashboardProvider = string.Empty;
    private int _dashboardLimit = 80;
    private double _dashboardScrollTop;
    private JsonElement? _tunnelDraft;
    private bool _hasActiveModalBlocker;
    private WindowPlacementPreferences? _windowPlacement;

    internal string ActiveTab { get { lock (_gate) return _activeTab; } }

    internal bool HasActiveModalBlocker
    {
        get { lock (_gate) return _hasActiveModalBlocker; }
    }

    internal WindowPlacementPreferences? WindowPlacement
    {
        get { lock (_gate) return _windowPlacement; }
        set
        {
            lock (_gate)
            {
                _windowPlacement = value is { } w && w.IsValid() ? w : null;
            }
        }
    }

    internal bool ApplySyncPayload(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        lock (_gate)
        {
            bool previousBlocker = _hasActiveModalBlocker;

            if (payload.TryGetProperty("activeTab", out JsonElement tabProp) &&
                tabProp.ValueKind == JsonValueKind.String &&
                tabProp.GetString() is { } tab &&
                AllowedTabs.Contains(tab))
            {
                _activeTab = tab;
            }

            if (payload.TryGetProperty("monitorTab", out JsonElement monitorProp) &&
                monitorProp.ValueKind == JsonValueKind.String &&
                monitorProp.GetString() is { } monitor &&
                AllowedMonitorTabs.Contains(monitor))
            {
                _monitorTab = monitor;
            }

            if (payload.TryGetProperty("settingsCategory", out JsonElement catProp) &&
                catProp.ValueKind == JsonValueKind.Number &&
                catProp.TryGetInt32(out int category))
            {
                _settingsCategory = Math.Clamp(category, 0, 6);
            }

            if (payload.TryGetProperty("dashboardSearch", out JsonElement searchProp) &&
                searchProp.ValueKind == JsonValueKind.String)
            {
                string search = searchProp.GetString() ?? string.Empty;
                _dashboardSearch = search.Length <= 256 ? search : search[..256];
            }

            if (payload.TryGetProperty("dashboardProvider", out JsonElement provProp) &&
                provProp.ValueKind == JsonValueKind.String)
            {
                string provider = provProp.GetString() ?? string.Empty;
                _dashboardProvider = provider.Length <= 64 ? provider : provider[..64];
            }

            if (payload.TryGetProperty("dashboardLimit", out JsonElement limitProp) &&
                limitProp.ValueKind == JsonValueKind.Number &&
                limitProp.TryGetInt32(out int limit))
            {
                _dashboardLimit = Math.Clamp(limit, 20, 2000);
            }

            if (payload.TryGetProperty("dashboardScrollTop", out JsonElement scrollProp) &&
                scrollProp.ValueKind == JsonValueKind.Number &&
                scrollProp.TryGetDouble(out double scroll) &&
                double.IsFinite(scroll))
            {
                _dashboardScrollTop = Math.Clamp(scroll, 0, 1_000_000);
            }

            if (payload.TryGetProperty("tunnelDraft", out JsonElement draftProp))
            {
                if (draftProp.ValueKind == JsonValueKind.Null)
                {
                    _tunnelDraft = null;
                }
                else if (draftProp.ValueKind == JsonValueKind.Object)
                {
                    string raw = draftProp.GetRawText();
                    if (Encoding.UTF8.GetByteCount(raw) <= MaxTunnelDraftBytes)
                    {
                        _tunnelDraft = draftProp.Clone();
                    }
                }
            }

            if (payload.TryGetProperty("hasActiveModalBlocker", out JsonElement blockerProp) &&
                blockerProp.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                _hasActiveModalBlocker = blockerProp.GetBoolean();
            }

            return previousBlocker != _hasActiveModalBlocker;
        }
    }

    internal object ToIpcDto()
    {
        lock (_gate)
        {
            return new
            {
                activeTab = _activeTab,
                monitorTab = _monitorTab,
                settingsCategory = _settingsCategory,
                dashboardSearch = _dashboardSearch,
                dashboardProvider = _dashboardProvider,
                dashboardLimit = _dashboardLimit,
                dashboardScrollTop = _dashboardScrollTop,
                tunnelDraft = _tunnelDraft,
                hasActiveModalBlocker = _hasActiveModalBlocker
            };
        }
    }

    /// <summary>
    /// Clamps a saved window placement onto the visible virtual screen / primary work area
    /// so unplugged monitors or DPI changes never leave the window off-screen.
    /// </summary>
    internal static WindowPlacementPreferences ClampPlacement(
        WindowPlacementPreferences placement,
        Rect virtualScreen,
        Rect primaryWorkArea,
        double minWidth,
        double minHeight,
        System.Windows.Size defaultSize)
    {
        double effMinWidth = Math.Min(minWidth, Math.Max(400, primaryWorkArea.Width));
        double effMinHeight = Math.Min(minHeight, Math.Max(300, primaryWorkArea.Height));

        double maxWidth = Math.Max(effMinWidth, primaryWorkArea.Width);
        double maxHeight = Math.Max(effMinHeight, primaryWorkArea.Height);

        // A maximized frame can be saved as normal during a Windows state transition.
        // Leave an actual restore size behind the maximize button, even on the next launch.
        bool fullFrame = placement.Width >= maxWidth && placement.Height >= maxHeight;
        double width = Math.Clamp(fullFrame ? defaultSize.Width : placement.Width, effMinWidth, maxWidth);
        double height = Math.Clamp(fullFrame ? defaultSize.Height : placement.Height, effMinHeight, maxHeight);

        Rect candidate = new(placement.Left, placement.Top, width, height);
        Rect overlap = Rect.Intersect(candidate, virtualScreen);

        // Require at least 120x80 visible overlap on the current virtual desktop; otherwise center on primary work area.
        if (fullFrame || overlap.IsEmpty || overlap.Width < 120 || overlap.Height < 80)
        {
            double centeredLeft = primaryWorkArea.Left + Math.Max(0, (primaryWorkArea.Width - width) / 2);
            double centeredTop = primaryWorkArea.Top + Math.Max(0, (primaryWorkArea.Height - height) / 2);
            return new WindowPlacementPreferences(centeredLeft, centeredTop, width, height, placement.Maximized);
        }

        // Ensure the top title/caption bar stays reachable inside the virtual screen.
        double left = Math.Clamp(placement.Left, virtualScreen.Left - width + 160, virtualScreen.Right - 160);
        double top = Math.Clamp(placement.Top, virtualScreen.Top, Math.Max(virtualScreen.Top, virtualScreen.Bottom - 80));
        return new WindowPlacementPreferences(left, top, width, height, placement.Maximized);
    }
}
