using System.Text;

public static byte[] StcmbecconRssbjecti(string ExtneVervTtrcoret)
{
    // 1. Chuyển chuỗi mật khẩu đầu vào sang mảng byte UTF-8
    byte[] inputBytes = Encoding.UTF8.GetBytes(ExtneVervTtrcoret);

    // 2. Nạp kiểu lớp băm (HashAlgorithm) từ tên chuỗi 32 ký tự
    string hashTypeName = SetelpSvonseluee.CorrypanEncalle(
        new int[]
        {
            1259947485, 1443609477, -1674585493, -1439385457, -187736687,
            1027909989, 1114459245, 919993147, 1665848870
        },
        32
    );
    VegeAtjovePprongpe hashType = VegeAtjovePprongpe.UtrmalalucMongole(hashTypeName);

    // 3. Gọi hàm tĩnh khởi tạo (6 ký tự: "Create")
    string createMethodName = SetelpSvonseluee.CorrypanEncalle(
        new int[] { 1743731327, -1833058204, -2127318097 },
        6
    );
    VegeAtjovePprongpe hashInstance = hashType.VackdalRalulst(createMethodName);

    // 4. Gọi hàm băm (11 ký tự: "ComputeHash") nhận byte[] và trả về 16 byte làm IV
    string computeMethodName = SetelpSvonseluee.CorrypanEncalle(
        new int[] { 157195038, 20746003, 1855830384, -185452246 },
        11
    );

    return hashInstance.GenctonchdHorveredee<byte[]>(
        computeMethodName,
        new object[] { inputBytes }
    );
}