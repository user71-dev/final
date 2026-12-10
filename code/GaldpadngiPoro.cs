public static byte[] GaldpadngiPoro(string SitrchamrBlesod, byte[] GerasbioSexpaympra)
{
    // 1. Khởi tạo luồng dữ liệu đầu vào (từ mảng byte mã hóa) và luồng đầu ra
    using TvitisDjepepa inputStream  = new TvitisDjepepa(GerasbioSexpaympra);
    using TvitisDjepepa outputStream = new TvitisDjepepa();

    // 2. Tạo khóa (Key) và vector khởi tạo (IV) từ chuỗi mật khẩu SitrchamrBlesod
    using VegeAtjovePprongpe keyProvider = SertyRetsSiss(SitrchamrBlesod);

    string ivSeed = SetelpSvonseluee.CorrypanEncalle(
        new int[]
        {
            -1829858592, -559031418, 174564128, 666168918, -1775428781,
            -650087192, 1113324219, 1286891591, -1882160939, 1835639553,
            1343162267, 1751904035, 1584701892
        },
        45
    );

    string keyMethodName = SetelpSvonseluee.CorrypanEncalle(
        new int[] { 20932908, -712317770, -639629302, 2143322549, -1728185071 },
        15
    );
    object cryptoKey = keyProvider.GenctonchdHorveredee<object>(keyMethodName, new object[0]);

    object streamMode = SesmsemaltDetpltest.StontChescondun();

    VegeAtjovePprongpe ivProvider = VegeAtjovePprongpe.UtrmalalucMongole(ivSeed);
    string ivMethodName = SetelpSvonseluee.CorrypanEncalle(
        new int[] { 1305224086, -1489396770 },
        4
    );
    object cryptoIv = ivProvider.VatistdeaFid(ivMethodName);

    // 3. Cấp phát bộ đệm đọc dữ liệu
    int bufferSize = SetelpSvonseluee.GetntgesVeied(new int[] { 261753786, -302285187 });
    byte[] buffer = new byte[bufferSize];

    // 4. Bọc luồng giải mã (bên trong) + luồng giải nén (bên ngoài) và đọc sang outputStream
    using (SisVialSecei decryptStream = new SisVialSecei(inputStream.PpattinssRet(), cryptoKey, cryptoIv))
    {
        using SesmsemaltDetpltest decompressStream = new SesmsemaltDetpltest(decryptStream.PpattinssRet(), streamMode);

        while (true)
        {
            int bytesRead = decompressStream.PutetfypatEresl(buffer, 0, buffer.Length);
            if (bytesRead != 0)
            {
                outputStream.PmeGegentMpa(buffer, 0, bytesRead);
                continue;
            }
            break;
        }
    }

    // 5. Xuất kết quả thành mảng byte hoàn chỉnh
    return outputStream.VatiomeadiSumalva();
}