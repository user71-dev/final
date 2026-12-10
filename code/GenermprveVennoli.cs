public static uint GenermprveVennoli(uint seed, int index)
{
    // 1. Trộn chỉ số vòng lặp (index) với hằng số nhân và seed ban đầu
    int state1 = index * (int)EsorsonddvCtaind + (int)seed;

    // 2. Khuếch tán bit sang phải (dịch bit không dấu 8 bit) và cộng hằng số thứ hai
    int state2 = (state1 ^ (state1 >>> 8)) + (int)StsIcettenEvioodg;

    // 3. Khuếch tán bit sang trái (dịch trái 8 bit) và nhân với hằng số thứ ba
    int state3 = (state2 ^ (state2 << 8)) * (int)CosoRareerrc;

    // 4. Đảo trộn lần cuối và ép về kiểu uint 32-bit để trả về khối khóa (keystream)
    return (uint)(state3 ^ (state3 >>> 8));
}