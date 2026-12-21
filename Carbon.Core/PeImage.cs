using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Text;

namespace Carbon.Core;

public sealed record DllInformation(string Path, string Architecture, bool Managed, string[] Exports);

internal sealed class PeImage
{
    internal byte[] Image { get; }
    internal PEHeader Header { get; }
    internal SectionHeader[] Sections { get; }
    internal bool Is64 { get; }
    internal PeImage(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || file.Length is < 128 or > 128 * 1024 * 1024) throw new InvalidDataException("DLL must exist and be between 128 bytes and 128 MiB.");
        byte[] bytes = File.ReadAllBytes(path);
        using var reader = new PEReader(new MemoryStream(bytes, false));
        var headers = reader.PEHeaders;
        Header = headers.PEHeader ?? throw new InvalidDataException("Missing PE optional header.");
        if ((headers.CoffHeader.Characteristics & System.Reflection.PortableExecutable.Characteristics.Dll) == 0)
            throw new InvalidDataException("The selected PE file is not a DLL.");
        if (headers.CoffHeader.Machine is not (Machine.I386 or Machine.Amd64)) throw new InvalidDataException("Only x86 and x64 native DLLs are supported.");
        Is64 = headers.CoffHeader.Machine == Machine.Amd64;
        if (Header.Magic != (Is64 ? PEMagic.PE32Plus : PEMagic.PE32)) throw new InvalidDataException("Machine and optional header architecture disagree.");
        if (Header.CorHeaderTableDirectory.Size != 0) throw new InvalidDataException("This is a managed .NET assembly. Native DLL injection requires a native DLL, not a regular C# class library.");
        if (Header.SizeOfImage is <= 0 or > 256 * 1024 * 1024 || Header.SizeOfHeaders <= 0 || Header.SizeOfHeaders > bytes.Length || Header.SizeOfHeaders > Header.SizeOfImage)
            throw new InvalidDataException("PE image dimensions are invalid or exceed 256 MiB.");
        if (Header.SectionAlignment < 4096) throw new InvalidDataException("Low-alignment PE images are not supported.");
        Sections = headers.SectionHeaders.ToArray();
        if (Sections.Length is < 1 or > 96) throw new InvalidDataException("PE section count is out of range.");
        Image = new byte[Header.SizeOfImage];
        bytes.AsSpan(0, Header.SizeOfHeaders).CopyTo(Image);
        foreach (var section in Sections)
        {
            Range(section.VirtualAddress, Math.Max(section.VirtualSize, section.SizeOfRawData));
            if (section.PointerToRawData < 0 || section.SizeOfRawData < 0 || (long)section.PointerToRawData + section.SizeOfRawData > bytes.Length)
                throw new InvalidDataException($"Section {section.Name} exceeds the file.");
            if (section.SizeOfRawData != 0) bytes.AsSpan(section.PointerToRawData, section.SizeOfRawData).CopyTo(Image.AsSpan(section.VirtualAddress));
        }
    }
    internal void Range(int rva, int count)
    {
        if (rva < 0 || count < 0 || (long)rva + count > Image.Length) throw new InvalidDataException("PE directory or section exceeds the image.");
    }
    internal uint U32(int rva) { Range(rva, 4); return BinaryPrimitives.ReadUInt32LittleEndian(Image.AsSpan(rva)); }
    internal ushort U16(int rva) { Range(rva, 2); return BinaryPrimitives.ReadUInt16LittleEndian(Image.AsSpan(rva)); }
    internal ulong U64(int rva) { Range(rva, 8); return BinaryPrimitives.ReadUInt64LittleEndian(Image.AsSpan(rva)); }
    internal ulong Pointer(int rva) => Is64 ? U64(rva) : U32(rva);
    internal void PutPointer(int rva, ulong value)
    {
        Range(rva, Is64 ? 8 : 4);
        if (Is64) BinaryPrimitives.WriteUInt64LittleEndian(Image.AsSpan(rva), value);
        else BinaryPrimitives.WriteUInt32LittleEndian(Image.AsSpan(rva), checked((uint)value));
    }
    internal int Rva(uint value) { int rva = checked((int)value); Range(rva, 1); return rva; }
    internal string Ascii(int rva, int max = 2048)
    {
        Range(rva, 1); int end = rva;
        while (end < Image.Length && end - rva < max && Image[end] != 0) end++;
        if (end == Image.Length || end - rva == max) throw new InvalidDataException("Unterminated PE string.");
        return Encoding.ASCII.GetString(Image, rva, end - rva);
    }
    internal string[] Exports()
    {
        var directory = Header.ExportTableDirectory;
        if (directory.Size == 0) return [];
        int rva = directory.RelativeVirtualAddress; Range(rva, 40);
        uint count = U32(rva + 24); if (count > 100000) throw new InvalidDataException("Export table is too large.");
        int table = Rva(U32(rva + 32)); Range(table, checked((int)count * 4));
        return Enumerable.Range(0, (int)count).Select(i => Ascii(Rva(U32(table + i * 4)))).Order(StringComparer.Ordinal).ToArray();
    }
    internal void Relocate(ulong address)
    {
        if (address == Header.ImageBase) return;
        var reloc = Header.BaseRelocationTableDirectory;
        if (reloc.Size == 0) throw new InvalidDataException("DLL cannot be relocated: its preferred address is occupied and it has no relocation directory.");
        int pos = reloc.RelativeVirtualAddress; Range(pos, reloc.Size); int end = checked(pos + reloc.Size);
        ulong delta = unchecked(address - Header.ImageBase);
        while (pos < end)
        {
            Range(pos, 8); uint page = U32(pos), block = U32(pos + 4);
            if (block < 8 || (block & 1) != 0 || block > end - pos) throw new InvalidDataException("Invalid relocation block.");
            for (int item = pos + 8; item < pos + block; item += 2)
            {
                ushort entry = U16(item); int type = entry >> 12;
                if (type == 0) continue;
                int target = checked((int)page + (entry & 0xFFF));
                if (type == 10 && Is64) PutPointer(target, unchecked(U64(target) + delta));
                else if (type == 3 && !Is64) PutPointer(target, unchecked(U32(target) + (uint)delta));
                else throw new InvalidDataException($"Unsupported relocation type {type}.");
            }
            pos += checked((int)block);
        }
    }
}
