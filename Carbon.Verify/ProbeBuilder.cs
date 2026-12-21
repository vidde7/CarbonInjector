using System.Buffers.Binary;
using System.Text;

namespace Carbon.Verify;

internal static class ProbeBuilder
{
    // The test DLL has no CRT: DllMain returns TRUE and Initialize returns the host PID through an imported Win32 function.
    internal static string Create(string directory, bool is64)
    {
        byte[] bytes = new byte[0xC00];
        void U16(int o, ushort v) => BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(o), v);
        void U32(int o, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(o), v);
        void U64(int o, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(o), v);
        void Text(int o, string v) => Encoding.ASCII.GetBytes(v).CopyTo(bytes, o);
        U16(0, 0x5A4D); U32(0x3C, 0x80); U32(0x80, 0x4550);
        U16(0x84, is64 ? (ushort)0x8664 : (ushort)0x14C); U16(0x86, 4);
        int optional = is64 ? 0xF0 : 0xE0; U16(0x94, (ushort)optional); U16(0x96, is64 ? (ushort)0x2022 : (ushort)0x2102);
        const int opt = 0x98;
        U16(opt, is64 ? (ushort)0x20B : (ushort)0x10B); bytes[opt + 2] = 14;
        U32(opt + 4, 0x200); U32(opt + 8, 0x600); U32(opt + 16, 0x1000); U32(opt + 20, 0x1000);
        if (is64) U64(opt + 24, 0x180000000); else { U32(opt + 24, 0x2000); U32(opt + 28, 0x10000000); }
        U32(opt + 32, 0x1000); U32(opt + 36, 0x200); U16(opt + 40, 6); U16(opt + 48, 6);
        U32(opt + 56, 0x5000); U32(opt + 60, 0x400); U16(opt + 68, 3); U16(opt + 70, 0x140);
        int directories;
        if (is64) { U64(opt + 72, 0x100000); U64(opt + 80, 0x1000); U64(opt + 88, 0x100000); U64(opt + 96, 0x1000); U32(opt + 108, 16); directories = opt + 112; }
        else { U32(opt + 72, 0x100000); U32(opt + 76, 0x1000); U32(opt + 80, 0x100000); U32(opt + 84, 0x1000); U32(opt + 92, 16); directories = opt + 96; }
        U32(directories, 0x2000); U32(directories + 4, 0xA0);
        U32(directories + 8, 0x3000); U32(directories + 12, 40);
        U32(directories + 5 * 8, 0x4000); U32(directories + 5 * 8 + 4, 12);
        U32(directories + 12 * 8, 0x3060); U32(directories + 12 * 8 + 4, is64 ? 16u : 8u);
        int sections = opt + optional;
        string[] names = [".text", ".edata", ".idata", ".reloc"];
        for (int i = 0; i < 4; i++)
        {
            int s = sections + i * 40; Text(s, names[i]); U32(s + 8, 0x200); U32(s + 12, (uint)(i + 1) * 0x1000);
            U32(s + 16, 0x200); U32(s + 20, (uint)(0x400 + i * 0x200));
            U32(s + 36, i == 0 ? 0x60000020 : i == 2 ? 0xC0000040 : 0x40000040);
        }
        byte[] entry = is64 ? [0xB8, 1, 0, 0, 0, 0xC3] : [0xB8, 1, 0, 0, 0, 0xC2, 0x0C, 0]; entry.CopyTo(bytes, 0x400);
        if (is64)
        {
            byte[] initialize = [0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15, 0x46, 0x20, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3];
            initialize.CopyTo(bytes, 0x410);
        }
        else { bytes[0x410] = 0xFF; bytes[0x411] = 0x15; U32(0x412, 0x10003060); bytes[0x416] = 0xC2; bytes[0x417] = 4; }
        const int ex = 0x600;
        U32(ex + 12, 0x2060); U32(ex + 16, 1); U32(ex + 20, 1); U32(ex + 24, 1);
        U32(ex + 28, 0x2040); U32(ex + 32, 0x2048); U32(ex + 36, 0x2050); U32(ex + 0x40, 0x1010); U32(ex + 0x48, 0x2080);
        Text(ex + 0x60, is64 ? "CarbonProbe.x64.dll" : "CarbonProbe.x86.dll"); Text(ex + 0x80, "Initialize");
        const int im = 0x800;
        U32(im, 0x3040); U32(im + 12, 0x30A0); U32(im + 16, 0x3060);
        if (is64) { U64(im + 0x40, 0x3080); U64(im + 0x60, 0x3080); }
        else { U32(im + 0x40, 0x3080); U32(im + 0x60, 0x3080); }
        Text(im + 0x82, "GetCurrentProcessId"); Text(im + 0xA0, "kernel32.dll");
        U32(0xA00, 0x1000); U32(0xA04, 12); U16(0xA08, is64 ? (ushort)0 : (ushort)0x3012);
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, is64 ? "CarbonProbe.x64.dll" : "CarbonProbe.x86.dll"); File.WriteAllBytes(path, bytes); return path;
    }
}
