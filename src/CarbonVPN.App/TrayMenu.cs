using System.ComponentModel;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using Forms = System.Windows.Forms;

namespace CarbonVPN.App;

internal readonly record struct TrayMenuState(
    bool CoreRunning,
    bool MainVpnEnabled,
    bool Busy = false,
    TrayQuickSelectData? QuickSelect = null,
    bool SimpleMode = false,
    bool WaitingForNetwork = false);

internal readonly record struct TrayMenuEntry(
    uint Command,
    string? Label,
    bool IsDefault = false,
    bool Disabled = false,
    bool Checked = false,
    bool RadioCheck = false,
    IReadOnlyList<TrayMenuEntry>? SubMenu = null);

internal static class TrayMenu
{
    internal const uint OpenWindow = 1;
    internal const uint ConnectVpn = 2;
    internal const uint DisconnectVpn = 3;
    internal const uint RefreshSubscription = 4;
    internal const uint Exit = 5;
    internal const uint SelectAutoMode = 6;
    internal const uint FavoriteServerBase = 1000;
    internal const uint FavoriteServerMax = 1999;
    internal const uint CountryBase = 2000;
    internal const uint CountryMax = 2999;

    private const uint MiimState = 0x0001;
    private const uint MiimId = 0x0002;
    private const uint MiimSubMenu = 0x0004;
    private const uint MiimString = 0x0040;
    private const uint MiimFType = 0x0100;
    private const uint MftRadioCheck = 0x0200;
    private const uint MftSeparator = 0x0800;
    private const uint MfsDisabled = 0x0003;
    private const uint MfsChecked = 0x0008;
    private const uint MfsDefault = 0x1000;
    private const uint TpmRightButton = 0x0002;
    private const uint TpmRightAlign = 0x0008;
    private const uint TpmBottomAlign = 0x0020;
    private const uint TpmVertical = 0x0040;
    private const uint TpmNoNotify = 0x0080;
    private const uint TpmReturnCmd = 0x0100;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;
    private const uint WmNull = 0;

    internal static IReadOnlyList<TrayMenuEntry> BuildEntries(TrayMenuState state)
    {
        List<TrayMenuEntry> entries =
        [
            new(OpenWindow, AppLocalization.T("app.tray.openWindow"), IsDefault: true),
            new(0, null)
        ];

        if (state.WaitingForNetwork)
        {
            entries.Add(new(DisconnectVpn, AppLocalization.T("app.tray.cancelStart"), Disabled: state.Busy));
        }
        else if (!state.CoreRunning)
        {
            entries.Add(new(ConnectVpn, AppLocalization.T("app.tray.connectVpn"), Disabled: state.Busy));
        }
        else if (!state.MainVpnEnabled)
        {
            entries.Add(new(ConnectVpn, AppLocalization.T("app.tray.connectVpn"), Disabled: state.Busy));
            entries.Add(new(DisconnectVpn, AppLocalization.T("app.tray.disconnectVpn"), Disabled: state.Busy));
        }
        else
        {
            entries.Add(new(DisconnectVpn, AppLocalization.T("app.tray.disconnectVpn"), Disabled: state.Busy));
        }

        if (!state.SimpleMode && state.QuickSelect is { } quick)
        {
            entries.Add(new(0, null));

            bool isPinnedMode = string.Equals(quick.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase) &&
                                !string.IsNullOrWhiteSpace(quick.MainPinnedServer);
            TrayCountryItem? currentCountry = quick.Countries.FirstOrDefault(
                c => string.Equals(c.CountryCode, quick.MainCountryCode, StringComparison.OrdinalIgnoreCase));
            string autoLabel = !string.IsNullOrWhiteSpace(quick.MainCountryCode)
                ? AppLocalization.F(
                    "app.tray.autoMode",
                    AppLocalization.CountryName(quick.MainCountryCode, currentCountry?.CountryNameRu ?? quick.ActiveCountryNameRu))
                : AppLocalization.T("app.tray.autoModeNoCountry");

            entries.Add(new(
                SelectAutoMode,
                autoLabel,
                Disabled: state.Busy || !quick.HasNodes,
                Checked: quick.HasNodes && !isPinnedMode,
                RadioCheck: true));

            List<TrayMenuEntry> favoriteChildren = [];
            if (quick.FavoriteServers.Count == 0)
            {
                favoriteChildren.Add(new(0, AppLocalization.T("app.tray.favoritesEmpty"), Disabled: true));
            }
            else
            {
                int count = Math.Min(quick.FavoriteServers.Count, (int)(FavoriteServerMax - FavoriteServerBase + 1));
                for (int i = 0; i < count; i++)
                {
                    TrayFavoriteServerItem fav = quick.FavoriteServers[i];
                    string label = FormatFavoriteLabel(fav);
                    favoriteChildren.Add(new(
                        FavoriteServerBase + (uint)i,
                        label,
                        Disabled: state.Busy,
                        Checked: fav.IsSelected,
                        RadioCheck: true));
                }
            }

            entries.Add(new(
                0,
                AppLocalization.T("app.tray.favoritesMenu"),
                Disabled: state.Busy,
                SubMenu: favoriteChildren));

            List<TrayMenuEntry> countryChildren = [];
            if (quick.Countries.Count == 0)
            {
                countryChildren.Add(new(0, AppLocalization.T("app.tray.countriesEmpty"), Disabled: true));
            }
            else
            {
                int count = Math.Min(quick.Countries.Count, (int)(CountryMax - CountryBase + 1));
                for (int i = 0; i < count; i++)
                {
                    TrayCountryItem country = quick.Countries[i];
                    string label = FormatCountryLabel(country);
                    countryChildren.Add(new(
                        CountryBase + (uint)i,
                        label,
                        Disabled: state.Busy,
                        Checked: country.IsSelected,
                        RadioCheck: true));
                }
            }

            entries.Add(new(
                0,
                AppLocalization.T("app.tray.countriesMenu"),
                Disabled: state.Busy,
                SubMenu: countryChildren));
        }

        if (!state.SimpleMode)
        {
            entries.Add(new(0, null));
            entries.Add(new(RefreshSubscription, AppLocalization.T("app.tray.refreshSubscriptions"), Disabled: state.Busy));
        }
        entries.Add(new(0, null));
        entries.Add(new(Exit, AppLocalization.T("app.tray.exit")));
        return entries;
    }

    internal static string EscapeMenuLabel(string label)
    {
        if (string.IsNullOrEmpty(label))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(label.Length + 4);
        int visibleChars = 0;
        const int maxVisibleChars = 80;
        foreach (char ch in label)
        {
            if (char.IsControl(ch))
            {
                continue;
            }

            if (visibleChars >= maxVisibleChars)
            {
                sb.Append('…');
                break;
            }

            if (ch == '&')
            {
                sb.Append("&&");
            }
            else
            {
                sb.Append(ch);
            }

            visibleChars++;
        }

        return sb.ToString().Trim();
    }

    private static string FormatFavoriteLabel(TrayFavoriteServerItem fav)
    {
        string label = fav.DisplayName;
        if (!string.IsNullOrWhiteSpace(fav.ProviderTitle))
        {
            label = $"{label} · {fav.ProviderTitle}";
        }

        if (fav.PingMs is > 0)
        {
            label = $"{label} · {AppLocalization.F("app.tray.pingMs", fav.PingMs.Value)}";
        }

        return label;
    }

    private static string FormatCountryLabel(TrayCountryItem country)
    {
        string name = AppLocalization.CountryName(country.CountryCode, country.CountryNameRu);
        if (country.BestPingMs is > 0)
        {
            return $"{name} · {AppLocalization.F("app.tray.pingMs", country.BestPingMs.Value)}";
        }

        return name;
    }

    internal static uint Show(nint owner, Rectangle iconBounds, TrayMenuState state)
    {
        var menu = CreatePopupMenu();
        if (menu == 0)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        try
        {
            var entries = BuildEntries(state);
            InsertItems(menu, entries);

            var alignment = Forms.SystemInformation.RightAlignedMenus ? TpmRightAlign : 0;
            var x = alignment == TpmRightAlign ? iconBounds.Right : iconBounds.Left;
            var workingArea = Forms.Screen.FromPoint(iconBounds.Location).WorkingArea;
            var opensDown = iconBounds.Bottom <= workingArea.Top;
            var y = opensDown ? iconBounds.Bottom : iconBounds.Top;
            var flags = TpmRightButton | TpmVertical | TpmNoNotify | TpmReturnCmd | alignment
                | (opensDown ? 0 : TpmBottomAlign);
            var parameters = new PopupParameters
            {
                Size = (uint)Marshal.SizeOf<PopupParameters>(),
                ExcludeLeft = iconBounds.Left,
                ExcludeTop = iconBounds.Top,
                ExcludeRight = iconBounds.Right,
                ExcludeBottom = iconBounds.Bottom
            };

            // Put the invisible owner on the icon's monitor so USER32 uses that monitor's DPI.
            SetWindowPos(owner, 0, iconBounds.Left, iconBounds.Top, 0, 0,
                SwpNoSize | SwpNoZOrder | SwpNoActivate);
            SetForegroundWindow(owner);

            var darkMode = DarkMenuTheme.Value;
            var previousMode = darkMode?.Enable(owner);
            try
            {
                return TrackPopupMenuEx(menu, flags, x, y, owner, ref parameters);
            }
            finally
            {
                if (previousMode is int mode)
                {
                    darkMode?.Restore(mode);
                }

                // Explorer tray menus need a posted message after tracking to reopen reliably.
                PostMessageW(owner, WmNull, 0, 0);
            }
        }
        finally
        {
            DestroyMenu(menu);
        }
    }

    private static void InsertItems(nint menu, IReadOnlyList<TrayMenuEntry> entries)
    {
        for (uint i = 0; i < entries.Count; i++)
        {
            var entry = entries[(int)i];
            if (entry.SubMenu is { } subEntries)
            {
                nint subMenu = CreatePopupMenu();
                if (subMenu == 0)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                bool attached = false;
                try
                {
                    InsertItems(subMenu, subEntries);
                    InsertItem(menu, i, entry, subMenu);
                    attached = true;
                }
                finally
                {
                    if (!attached)
                    {
                        DestroyMenu(subMenu);
                    }
                }
            }
            else
            {
                InsertItem(menu, i, entry, subMenu: 0);
            }
        }
    }

    private static void InsertItem(nint menu, uint position, TrayMenuEntry entry, nint subMenu)
    {
        if (entry.Label is null)
        {
            var sep = new MenuItemInfo
            {
                Size = (uint)Marshal.SizeOf<MenuItemInfo>(),
                Mask = MiimFType,
                Type = MftSeparator
            };
            if (!InsertMenuItemW(menu, position, true, ref sep))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            return;
        }

        uint state = 0;
        if (entry.IsDefault) state |= MfsDefault;
        if (entry.Disabled) state |= MfsDisabled;
        if (entry.Checked) state |= MfsChecked;

        uint type = entry.RadioCheck ? MftRadioCheck : 0;
        uint mask = MiimString | (state != 0 ? MiimState : 0) | (type != 0 ? MiimFType : 0);
        if (subMenu != 0)
        {
            mask |= MiimSubMenu;
        }
        else if (entry.Command != 0)
        {
            mask |= MiimId;
        }

        var item = new MenuItemInfo
        {
            Size = (uint)Marshal.SizeOf<MenuItemInfo>(),
            Mask = mask,
            Type = type,
            State = state,
            Id = entry.Command,
            SubMenu = subMenu,
            Text = EscapeMenuLabel(entry.Label)
        };
        if (!InsertMenuItemW(menu, position, true, ref item))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    private static readonly Lazy<MenuTheme?> DarkMenuTheme = new(MenuTheme.TryLoad);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int SetPreferredAppMode(int mode);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    [return: MarshalAs(UnmanagedType.I1)]
    private delegate bool AllowDarkModeForWindow(nint window, [MarshalAs(UnmanagedType.I1)] bool allow);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void FlushMenuThemes();

    private sealed class MenuTheme(
        SetPreferredAppMode setPreferredAppMode,
        AllowDarkModeForWindow? allowDarkModeForWindow,
        FlushMenuThemes? flushMenuThemes)
    {
        private const int ForceDark = 2;
        private const uint LoadLibrarySearchSystem32 = 0x00000800;

        internal static MenuTheme? TryLoad()
        {
            // On Windows 10 1809, ordinal 135 has a different signature.
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 18362))
            {
                return null;
            }

            var library = LoadLibraryExW("uxtheme.dll", 0, LoadLibrarySearchSystem32);
            if (library == 0)
            {
                return null;
            }

            var setMode = GetOrdinal<SetPreferredAppMode>(library, 135);
            if (setMode is null)
            {
                NativeLibrary.Free(library);
                return null;
            }

            // Keep the system module loaded for the lifetime of these delegates.
            return new MenuTheme(setMode, GetOrdinal<AllowDarkModeForWindow>(library, 133),
                GetOrdinal<FlushMenuThemes>(library, 136));
        }

        internal int? Enable(nint owner)
        {
            if (Forms.SystemInformation.HighContrast)
            {
                return null;
            }

            var previousMode = setPreferredAppMode(ForceDark);
            allowDarkModeForWindow?.Invoke(owner, true);
            flushMenuThemes?.Invoke();
            return previousMode;
        }

        internal void Restore(int previousMode)
        {
            setPreferredAppMode(previousMode);
            flushMenuThemes?.Invoke();
        }

        private static T? GetOrdinal<T>(nint module, int ordinal) where T : Delegate
        {
            var function = GetProcAddress(module, ordinal);
            return function == 0 ? null : Marshal.GetDelegateForFunctionPointer<T>(function);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MenuItemInfo
    {
        public uint Size, Mask, Type, State, Id;
        public nint SubMenu, CheckedBitmap, UncheckedBitmap;
        public nuint ItemData;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? Text;
        public uint TextLength;
        public nint ItemBitmap;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PopupParameters
    {
        public uint Size;
        public int ExcludeLeft, ExcludeTop, ExcludeRight, ExcludeBottom;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint CreatePopupMenu();

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InsertMenuItemW(nint menu, uint item, bool byPosition, ref MenuItemInfo info);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern uint TrackPopupMenuEx(nint menu, uint flags, int x, int y, nint owner,
        ref PopupParameters parameters);

    [DllImport("user32.dll")]
    private static extern bool DestroyMenu(nint menu);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint window);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(nint window, nint insertAfter, int x, int y, int width, int height, uint flags);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern bool PostMessageW(nint window, uint message, nint wParam, nint lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern nint LoadLibraryExW(string fileName, nint file, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern nint GetProcAddress(nint module, nint ordinal);
}
