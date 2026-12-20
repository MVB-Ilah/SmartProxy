# Draws app.ico (blue rounded square, white globe, green "route around" arrow).
# Run once after changing the design:  powershell -File SmartProxy\make-icon.ps1
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

public static class IconMaker
{
    static Bitmap Draw(int s)
    {
        var bmp = new Bitmap(s, s, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            float pad = s <= 16 ? 0 : s * 0.04f, w = s - 2 * pad, r = w * 0.24f;
            using (var path = new GraphicsPath())
            {
                path.AddArc(pad, pad, 2 * r, 2 * r, 180, 90);
                path.AddArc(pad + w - 2 * r, pad, 2 * r, 2 * r, 270, 90);
                path.AddArc(pad + w - 2 * r, pad + w - 2 * r, 2 * r, 2 * r, 0, 90);
                path.AddArc(pad, pad + w - 2 * r, 2 * r, 2 * r, 90, 90);
                path.CloseFigure();
                using (var bg = new LinearGradientBrush(new PointF(0, 0), new PointF(s, s),
                    Color.FromArgb(0x3B, 0x82, 0xF6), Color.FromArgb(0x1D, 0x4E, 0xD8)))
                    g.FillPath(bg, path);
            }

            // globe
            float c = s * 0.5f, gr = s * 0.30f, sw = Math.Max(1.2f, s * 0.06f);
            using (var pen = new Pen(Color.White, sw))
            {
                g.DrawEllipse(pen, c - gr, c - gr, 2 * gr, 2 * gr);
                g.DrawEllipse(pen, c - gr * 0.45f, c - gr, gr * 0.9f, 2 * gr);
                g.DrawLine(pen, c - gr, c, c + gr, c);
                if (s >= 32)
                {
                    float y = gr * 0.55f, x = (float)Math.Sqrt(gr * gr - y * y);
                    g.DrawLine(pen, c - x, c - y, c + x, c - y);
                    g.DrawLine(pen, c - x, c + y, c + x, c + y);
                }
            }

            // arrow swinging around the globe: the detour through the tailnet
            if (s >= 24)
            {
                float ar = s * 0.40f;
                using (var pen = new Pen(Color.FromArgb(0x4A, 0xDE, 0x80), Math.Max(1.5f, s * 0.075f)))
                {
                    pen.StartCap = LineCap.Round;
                    pen.CustomEndCap = new AdjustableArrowCap(2.2f, 2.2f, true);
                    g.DrawArc(pen, c - ar, c - ar, 2 * ar, 2 * ar, 200, 110);
                }
            }
        }
        return bmp;
    }

    // Classic DIB entries (not PNG) so System.Drawing on .NET Framework reads every size.
    static byte[] Dib(Bitmap b)
    {
        int s = b.Width, maskRow = ((s + 31) / 32) * 4;
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        w.Write(40); w.Write(s); w.Write(s * 2); w.Write((short)1); w.Write((short)32);
        w.Write(0); w.Write(s * s * 4 + maskRow * s); w.Write(0); w.Write(0); w.Write(0); w.Write(0);
        for (int y = s - 1; y >= 0; y--)
            for (int x = 0; x < s; x++) { var p = b.GetPixel(x, y); w.Write(p.B); w.Write(p.G); w.Write(p.R); w.Write(p.A); }
        w.Write(new byte[maskRow * s]);
        return ms.ToArray();
    }

    public static void Save(string file)
    {
        int[] sizes = { 16, 20, 24, 32, 40, 48, 64, 256 };
        var data = new byte[sizes.Length][];
        for (int i = 0; i < sizes.Length; i++)
            using (var b = Draw(sizes[i]))
            {
                if (sizes[i] == 256) { var ms = new MemoryStream(); b.Save(ms, ImageFormat.Png); data[i] = ms.ToArray(); }
                else data[i] = Dib(b);
            }
        using (var w = new BinaryWriter(File.Create(file)))
        {
            w.Write((short)0); w.Write((short)1); w.Write((short)sizes.Length);
            int off = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++)
            {
                w.Write((byte)(sizes[i] % 256)); w.Write((byte)(sizes[i] % 256)); w.Write((byte)0); w.Write((byte)0);
                w.Write((short)1); w.Write((short)32); w.Write(data[i].Length); w.Write(off);
                off += data[i].Length;
            }
            foreach (var d in data) w.Write(d);
        }
        using (var b = Draw(256)) b.Save(Path.ChangeExtension(file, ".png"), ImageFormat.Png);
    }
}
'@
[IconMaker]::Save((Join-Path $PSScriptRoot 'app.ico'))
