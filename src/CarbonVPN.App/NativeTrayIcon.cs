using CarbonVPN.Core.Services;
using System.ComponentModel;
using System.Drawing;
using System.Runtime.InteropServices;
using Forms = System.Windows.Forms;

namespace CarbonVPN.App;

internal interface ITrayIconSurface : IDisposable
{
    void Update(Icon icon, string tooltip);
    void ShowBalloon(string title, string message, Forms.ToolTipIcon icon);
}

// Shell queues balloons for one icon. Completion callbacks refer to the oldest
// accepted notification, including dismissals that do not activate anything.
internal sealed class TrayBalloonActions
{
    private readonly Queue<Action> _pending = new();

    internal void Send(Func<bool> publish, Action click)
    {
        if (!publish()) return;
        while (_pending.Count >= 16) _pending.Dequeue();
        _pending.Enqueue(click);
    }

    internal void Complete(bool clicked)
    {
        if (_pending.TryDequeue(out var click) && clicked) click();
    }

    internal void Clear() => _pending.Clear();
}

internal sealed class NativeTrayIcon : Forms.NativeWindow, ITrayIconSurface
{
    private const int TrayCallback = 0x8001;
    private const int WmContextMenu = 0x007B;
    private const int WmLeftButtonUp = 0x0202;
    private const int WmRightButtonUp = 0x0205;
    private const int NinSelect = 0x0400;
    private const int NinKeySelect = 0x0401;
    private const int NinBalloonUserClick = 0x0405;
    private const int NinBalloonHide = 0x0403;
    private const int NinBalloonTimeout = 0x0404;
    private readonly TrayBalloonActions _balloons = new();

    private const uint NimAdd = 0;
    private const uint NimModify = 1;
    private const uint NimDelete = 2;
    private const uint NimSetFocus = 3;
    private const uint NimSetVersion = 4;
    private const uint NifMessage = 0x01;
    private const uint NifIcon = 0x02;
    private const uint NifTip = 0x04;
    private const uint NifInfo = 0x10;
    private const uint NifShowTip = 0x80;
    private const uint NotifyIconVersion4 = 4;
    private const uint IconId = 1;
    private const int WsExToolWindow = 0x80;
    private const uint MsgfltAllow = 1;

    private static readonly uint TaskbarCreated = RegisterWindowMessageW("TaskbarCreated");
    private readonly Action _activate;
    private readonly Func<TrayMenuState> _getMenuState;
    private readonly Action<uint> _menuSelected;
    private Icon _icon;
    private string _tooltip = "CarbonVPN";
    private bool _version4;
    private bool _menuOpen;
    private bool _disposed;

    internal NativeTrayIcon(
        Icon icon,
        Action activate,
        Func<TrayMenuState> getMenuState,
        Action<uint> menuSelected,
        string caption = "CarbonVPN")
    {
        _icon = icon;
        _activate = activate;
        _getMenuState = getMenuState;
        _menuSelected = menuSelected;
        // A hidden top-level HWND receives Explorer broadcasts and owns the native menu.
        CreateHandle(new Forms.CreateParams { Caption = caption, ExStyle = WsExToolWindow });
        // Explorer sends these messages even when CarbonVPN runs elevated.
        ChangeWindowMessageFilterEx(Handle, TrayCallback, MsgfltAllow, 0);
        if (TaskbarCreated != 0)
        {
            ChangeWindowMessageFilterEx(Handle, TaskbarCreated, MsgfltAllow, 0);
        }

        AddToTaskbar();
    }

    public void Update(Icon icon, string tooltip)
    {
        tooltip = Limit(tooltip, 127);
        if (icon == _icon && tooltip == _tooltip)
        {
            return;
        }

        _icon = icon;
        _tooltip = tooltip;
        var data = IconData(NifIcon | NifTip | NifShowTip);
        Shell_NotifyIconW(NimModify, ref data);
    }

    public void ShowBalloon(string title, string message, Forms.ToolTipIcon icon) =>
        ShowBalloon(title, message, icon, _activate);

    internal void ShowBalloon(string title, string message, Forms.ToolTipIcon icon, Action click)
    {
        if (_disposed) return;
        var data = IconData(NifInfo);
        data.Info = Limit(message, 255);
        data.InfoTitle = Limit(title, 63);
        data.InfoFlags = (uint)icon;
        _balloons.Send(() => Shell_NotifyIconW(NimModify, ref data), click);
    }

    protected override void WndProc(ref Forms.Message message)
    {
        if (_disposed)
        {
            base.WndProc(ref message);
            return;
        }

        if (TaskbarCreated != 0 && message.Msg == TaskbarCreated)
        {
            _balloons.Clear();
            AddToTaskbar();
            return;
        }

        if (message.Msg == TrayCallback)
        {
            var data = (uint)message.LParam.ToInt64();
            var id = _version4 ? data >> 16 : (uint)message.WParam.ToInt64();
            if (id == IconId)
            {
                switch (data & 0xffff)
                {
                    case WmContextMenu when _version4:
                    case WmRightButtonUp when !_version4:
                        OpenMenu();
                        break;
                    case NinBalloonHide:
                    case NinBalloonTimeout:
                        _balloons.Complete(clicked: false);
                        break;
                    case NinBalloonUserClick:
                        _balloons.Complete(clicked: true);
                        break;
                    case NinSelect when _version4:
                    case NinKeySelect when _version4:
                    case WmLeftButtonUp:
                        _activate();
                        break;
                }
            }
            return;
        }

        base.WndProc(ref message);
    }

    private void AddToTaskbar()
    {
        var data = IconData(NifMessage | NifIcon | NifTip | NifShowTip);
        data.CallbackMessage = TrayCallback;
        if (Shell_NotifyIconW(NimAdd, ref data))
        {
            data = IconData(0);
            data.Version = NotifyIconVersion4;
            _version4 = Shell_NotifyIconW(NimSetVersion, ref data);
        }
    }

    private void OpenMenu()
    {
        if (_menuOpen)
        {
            return;
        }

        _menuOpen = true;
        try
        {
            var identifier = new NotifyIconIdentifier
            {
                Size = (uint)Marshal.SizeOf<NotifyIconIdentifier>(),
                Window = Handle,
                Id = IconId
            };
            var iconBounds = Shell_NotifyIconGetRect(ref identifier, out var rect) == 0
                && rect.Right > rect.Left && rect.Bottom > rect.Top
                ? Rectangle.FromLTRB(rect.Left, rect.Top, rect.Right, rect.Bottom)
                : new Rectangle(Forms.Cursor.Position, Size.Empty);
            var command = TrayMenu.Show(Handle, iconBounds, _getMenuState());
            if (_disposed)
            {
                return;
            }

            if (command != 0)
            {
                _menuSelected(command);
            }
            else if (GetForegroundWindow() == Handle)
            {
                var data = IconData(0);
                Shell_NotifyIconW(NimSetFocus, ref data);
            }
        }
        catch (Win32Exception ex)
        {
            ShowBalloon("CarbonVPN", MihomoConfigGenerator.SanitizeUiError(ex.Message), Forms.ToolTipIcon.Warning);
        }
        finally
        {
            _menuOpen = false;
        }
    }

    private NotifyIconData IconData(uint flags) => new()
    {
        Size = (uint)Marshal.SizeOf<NotifyIconData>(),
        Window = Handle,
        Id = IconId,
        Flags = flags,
        Icon = _icon.Handle,
        Tip = _tooltip,
        Info = string.Empty,
        InfoTitle = string.Empty
    };

    private static string Limit(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..(maxLength - 3)] + "...";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _balloons.Clear();
        var data = IconData(0);
        Shell_NotifyIconW(NimDelete, ref data);
        DestroyHandle();
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint Size;
        public nint Window;
        public uint Id, Flags, CallbackMessage;
        public nint Icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string Tip;
        public uint State, StateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Info;
        public uint Version;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string InfoTitle;
        public uint InfoFlags;
        public Guid Guid;
        public nint BalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NotifyIconIdentifier
    {
        public uint Size;
        public nint Window;
        public uint Id;
        public Guid Guid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left, Top, Right, Bottom;
    }

    [DllImport("shell32.dll", ExactSpelling = true)]
    private static extern bool Shell_NotifyIconW(uint message, ref NotifyIconData data);

    [DllImport("shell32.dll", ExactSpelling = true)]
    private static extern int Shell_NotifyIconGetRect(ref NotifyIconIdentifier identifier, out Rect rect);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint RegisterWindowMessageW(string message);

    [DllImport("user32.dll")]
    private static extern bool ChangeWindowMessageFilterEx(nint window, uint message, uint action, nint changeInfo);

    [DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();
}
