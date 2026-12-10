using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

[MethodImpl(MethodImplOptions.NoInlining)]
public static byte[] OpanduplldGessegeq(uint globalKey, int[] encodedInts, int outputLength)
{
    // 1. Lấy ModuleVersionId (GUID 16 byte) của hàm đã gọi CorrypanEncalle (cách 2 tầng StackFrame)
    byte[] mvidBytes = new StackFrame(2).GetMethod().Module.ModuleVersionId.ToByteArray();

    // 2. Gộp 16 byte GUID thành 1 khóa 32-bit bằng phép XOR 4 khối 4-byte
    uint part0 = BitConverter.ToUInt32(mvidBytes, 0);
    uint part1 = BitConverter.ToUInt32(mvidBytes, 4);
    uint part2 = BitConverter.ToUInt32(mvidBytes, 8);
    uint part3 = BitConverter.ToUInt32(mvidBytes, 12);
    uint mvidKey = part0 ^ part1 ^ part2 ^ part3;

    // 3. Tạo seed giải mã riêng cho chuỗi này từ phần tử đầu tiên (encodedInts[0]), khóa chung và MVID
    uint seed = (uint)encodedInts[0] ^ globalKey ^ mvidKey;

    // 4. Giải mã từng phần tử từ index 1 trở đi bằng khóa dòng (stream cipher)
    for (int i = 1; i < encodedInts.Length; i++)
    {
        uint keystream = GenermprveVennoli(seed, i);
        encodedInts[i] ^= (int)keystream;
    }

    // 5. Bỏ qua 4 byte đầu (encodedInts[0] là seed) và chép đúng outputLength byte kết quả ra mảng byte[]
    const int headerOffset = 4;
    byte[] decryptedBytes = new byte[outputLength];
    Buffer.BlockCopy(encodedInts, headerOffset, decryptedBytes, 0, decryptedBytes.Length);

    return decryptedBytes;
}