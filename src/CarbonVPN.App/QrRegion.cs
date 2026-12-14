using System.Drawing;
using System.Drawing.Imaging;
using System.Windows.Forms;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.App;

// WinForms mouse positions and CopyFromScreen both use physical pixels in the
// PerMonitorV2 process, including for monitors at negative desktop coordinates.
internal sealed class QrRegion : Form
{
    private Point? _anchor;
    private Rectangle _selection;

    private QrRegion()
    {
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.Manual;
        AutoScaleMode = AutoScaleMode.None;
        BackColor = Color.FromArgb(11, 13, 16);
        Opacity = .52;
        DoubleBuffered = true;
        TopMost = true;
        ShowInTaskbar = false;
        Cursor = Cursors.Cross;
        KeyPreview = true;
        Bounds = SystemInformation.VirtualScreen;
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        Bounds = SystemInformation.VirtualScreen;
        Activate();
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        if (e.KeyCode == Keys.Escape) DialogResult = DialogResult.Cancel;
        base.OnKeyDown(e);
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        if (e.Button != MouseButtons.Left) { DialogResult = DialogResult.Cancel; return; }
        _anchor = MousePosition;
        Capture = true;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        if (_anchor is not { } a) return;
        var b = MousePosition;
        _selection = Rectangle.FromLTRB(Math.Min(a.X, b.X), Math.Min(a.Y, b.Y), Math.Max(a.X, b.X), Math.Max(a.Y, b.Y));
        Invalidate();
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
        if (_anchor == null) return;
        OnMouseMove(e);
        Capture = false;
        DialogResult = _selection.Width >= 24 && _selection.Height >= 24 ? DialogResult.OK : DialogResult.Cancel;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var bounds = RectangleToClient(Screen.FromPoint(MousePosition).WorkingArea);
        string fontFamily = AppLocalization.CurrentLanguage == AppLanguages.ZhCn ? "Microsoft YaHei UI" : "Segoe UI";
        using var font = new Font(fontFamily, 13, FontStyle.Bold);
        var hint = new Rectangle(bounds.Left, bounds.Top + 35, bounds.Width, 44);
        TextRenderer.DrawText(e.Graphics, AppLocalization.T("app.qr.regionHint"), font, hint,
            Color.White, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        if (_anchor == null || _selection.IsEmpty) return;
        var rect = RectangleToClient(_selection);
        using var pen = new Pen(Color.FromArgb(70, 223, 171), 3);
        e.Graphics.FillRectangle(Brushes.DimGray, rect);
        e.Graphics.DrawRectangle(pen, rect);
    }

    public static async Task<(byte[] Pixels, int Width, int Height)?> PickAsync()
    {
        using var overlay = new QrRegion();
        if (overlay.ShowDialog() != DialogResult.OK) return null;
        Rectangle r = overlay._selection;
        if ((long)r.Width * r.Height > 24_000_000) throw new System.IO.InvalidDataException(AppLocalization.T("app.qr.regionTooLarge"));
        await Task.Delay(130);
        using var image = new Bitmap(r.Width, r.Height, PixelFormat.Format32bppArgb);
        using (var graphics = Graphics.FromImage(image))
            graphics.CopyFromScreen(r.Location, Point.Empty, r.Size);
        var data = image.LockBits(new Rectangle(Point.Empty, r.Size), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            var pixels = new byte[checked(r.Width * r.Height * 4)];
            System.Runtime.InteropServices.Marshal.Copy(data.Scan0, pixels, 0, pixels.Length);
            return (pixels, r.Width, r.Height);
        }
        finally { image.UnlockBits(data); }
    }
}
