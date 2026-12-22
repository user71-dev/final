"""Generate Control Flow Hijacking document (.docx)"""
import os
from docx import Document
from docx.shared import Pt, Inches, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(SCRIPT_DIR, "Control_Flow_Hijacking_DLL_Sideloading.docx")

doc = Document()

# --- Styles ---
style = doc.styles['Normal']
font = style.font
font.name = 'Times New Roman'
font.size = Pt(13)
style.paragraph_format.space_after = Pt(6)
style.paragraph_format.line_spacing = 1.5

for level in range(1, 4):
    hs = doc.styles[f'Heading {level}']
    hs.font.name = 'Times New Roman'
    hs.font.color.rgb = RGBColor(0, 0, 0)
    hs.font.bold = True
    if level == 1:
        hs.font.size = Pt(18)
    elif level == 2:
        hs.font.size = Pt(15)
    else:
        hs.font.size = Pt(13)

def add_para(text, bold=False, italic=False, indent=False):
    p = doc.add_paragraph()
    if indent:
        p.paragraph_format.left_indent = Cm(1)
    run = p.add_run(text)
    run.bold = bold
    run.italic = italic
    return p

def add_bullet(text, level=0, bold_prefix=None):
    p = doc.add_paragraph(style='List Bullet')
    p.paragraph_format.left_indent = Cm(1.5 + level * 1)
    if bold_prefix:
        r = p.add_run(bold_prefix)
        r.bold = True
        p.add_run(text)
    else:
        p.add_run(text)
    return p

def add_note(text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(1)
    p.paragraph_format.space_before = Pt(6)
    r = p.add_run("📌 ")
    r = p.add_run(text)
    r.italic = True
    r.font.color.rgb = RGBColor(80, 80, 80)
    return p

def add_diagram_placeholder(caption):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run(f"[Chèn sơ đồ draw.io: {caption}]")
    r.italic = True
    r.font.color.rgb = RGBColor(150, 50, 50)
    r.font.size = Pt(12)
    return p

def add_simple_table(headers, rows):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = 'Table Grid'
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = ""
        r = cell.paragraphs[0].add_run(h)
        r.bold = True
        r.font.size = Pt(12)
        r.font.name = 'Times New Roman'
        # shade header
        shading = cell._element.get_or_add_tcPr()
        s = shading.makeelement(qn('w:shd'), {
            qn('w:val'): 'clear',
            qn('w:color'): 'auto',
            qn('w:fill'): 'D9E2F3'
        })
        shading.append(s)
    for ri, row in enumerate(rows):
        for ci, val in enumerate(row):
            cell = table.rows[ri + 1].cells[ci]
            cell.text = ""
            r = cell.paragraphs[0].add_run(str(val))
            r.font.size = Pt(12)
            r.font.name = 'Times New Roman'
    return table

# ============================================================
# TITLE PAGE
# ============================================================
for _ in range(6):
    doc.add_paragraph()

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("CONTROL FLOW HIJACKING\nQUA KỸ THUẬT DLL SIDELOADING")
r.bold = True
r.font.size = Pt(24)
r.font.name = 'Times New Roman'

doc.add_paragraph()
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("Phân tích điều kiện, cơ chế kỹ thuật\nvà ứng dụng thực tế")
r.font.size = Pt(14)
r.italic = True

for _ in range(8):
    doc.add_paragraph()

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("Tháng 12/2026")
r.font.size = Pt(13)

doc.add_page_break()

# ============================================================
# MỤC LỤC
# ============================================================
doc.add_heading('MỤC LỤC', level=1)
toc_items = [
    "1. Khái niệm Control Flow Hijacking",
    "2. DLL Sideloading — Một hình thức Control Flow Hijacking",
    "3. Điều kiện để thực hiện",
    "4. Cơ chế kỹ thuật hoạt động",
    "   4.1. DLL Search Order của Windows",
    "   4.2. Luồng tấn công DLL Sideloading",
    "   4.3. DLL Proxying — Duy trì chức năng gốc",
    "5. Phương pháp tìm EXE phù hợp",
    "6. Hai EXE có chữ ký hợp lệ",
    "   6.1. WerFault.exe (Windows Error Reporting)",
    "   6.2. MpCmdRun.exe (Microsoft Defender)",
    "7. So sánh với các kỹ thuật liên quan",
    "8. Tài liệu tham khảo",
]
for item in toc_items:
    p = doc.add_paragraph(item)
    p.paragraph_format.space_after = Pt(2)

doc.add_page_break()

# ============================================================
# 1. KHÁI NIỆM
# ============================================================
doc.add_heading('1. Khái niệm Control Flow Hijacking', level=1)

add_para(
    'Control Flow Hijacking (chiếm quyền luồng thực thi) là thuật ngữ chỉ '
    'các kỹ thuật khiến một chương trình hợp lệ thực thi đoạn code không '
    'phải của nó, mà không cần thay đổi trực tiếp file EXE gốc.'
)

add_para(
    'Nói đơn giản: chương trình A đáng lẽ chạy theo flow bình thường '
    '(A → B → C), nhưng attacker can thiệp khiến nó rẽ sang '
    'flow khác (A → B → [code độc hại] → C). Chương trình vẫn "tưởng" '
    'mình đang chạy bình thường, nhưng thực tế đã thực thi code của attacker.'
)

add_para('Có nhiều cách để hijack control flow:', bold=True)

methods = [
    ("Stack-based: ", "Ghi đè return address trên stack (buffer overflow, ROP chain)"),
    ("Data pointer: ", "Ghi đè function pointer, vtable, hoặc callback trong memory"),
    ("DLL Hijacking/Sideloading: ", "Đặt DLL giả vào vị trí mà EXE hợp lệ sẽ load → "
     "code trong DLL giả được thực thi trong context của EXE đó"),
    ("Import Address Table (IAT): ", "Sửa bảng import của process đang chạy"),
]
for prefix, text in methods:
    add_bullet(text, bold_prefix=prefix)

add_note(
    'Điểm chung: attacker không sửa file EXE, mà tận dụng cơ chế '
    'có sẵn của hệ điều hành để "cướp" luồng thực thi.'
)

doc.add_page_break()

# ============================================================
# 2. DLL SIDELOADING
# ============================================================
doc.add_heading('2. DLL Sideloading — Một hình thức Control Flow Hijacking', level=1)

add_para(
    'DLL Sideloading là kỹ thuật đặt một DLL độc hại vào cùng thư mục với một '
    'file EXE hợp lệ (có chữ ký số), lợi dụng thứ tự tìm kiếm DLL (DLL Search Order) '
    'của Windows để EXE load DLL giả thay vì DLL thật.'
)

add_para('Tại sao đây là Control Flow Hijacking?', bold=True)

add_para(
    'Khi EXE gọi LoadLibrary("example.dll"), Windows tìm file DLL theo thứ tự '
    'ưu tiên nhất định. Nếu attacker đặt sẵn một "example.dll" giả ở vị trí có '
    'độ ưu tiên cao hơn DLL thật, Windows sẽ load DLL giả. Lúc này:'
)

hijack_steps = [
    'EXE hợp lệ (có chữ ký) khởi động bình thường',
    'EXE gọi LoadLibrary → Windows tìm DLL theo search order',
    'DLL giả của attacker được load thay vì DLL thật',
    'DllMain của DLL giả chạy → control flow bị hijack',
    'Code của attacker thực thi trong context (PID, quyền, chữ ký) của EXE hợp lệ',
]
for i, step in enumerate(hijack_steps, 1):
    add_bullet(f'{step}')

add_diagram_placeholder(
    'So sánh Normal Flow vs Hijacked Flow — '
    'hai luồng song song cho thấy điểm rẽ nhánh'
)

add_para('Ưu điểm của kỹ thuật này so với các hình thức hijack khác:', bold=True)

advantages = [
    ("Không cần exploit: ", "Không khai thác lỗ hổng memory (buffer overflow, use-after-free). "
     "Chỉ cần đặt file đúng chỗ."),
    ("Bypass security: ", "EXE có chữ ký hợp lệ → AV/EDR tin tưởng process đó → "
     "DLL được load trong context đáng tin cậy."),
    ("Persistence dễ dàng: ", "Chỉ cần đảm bảo DLL nằm đúng vị trí khi EXE khởi động."),
    ("Stealth cao: ", "Process hiển thị trên Task Manager là EXE hợp lệ, "
     "không phải file lạ."),
]
for prefix, text in advantages:
    add_bullet(text, bold_prefix=prefix)

doc.add_page_break()

# ============================================================
# 3. ĐIỀU KIỆN
# ============================================================
doc.add_heading('3. Điều kiện để thực hiện', level=1)

add_para(
    'Không phải EXE nào cũng bị khai thác bằng DLL Sideloading. '
    'Cần thỏa mãn đồng thời các điều kiện sau:'
)

doc.add_heading('3.1. Về phía EXE mục tiêu', level=2)

exe_conditions = [
    ("EXE có chữ ký số hợp lệ: ",
     "Chữ ký từ nhà phát hành đáng tin cậy (Microsoft, Adobe, HP, Intel...). "
     "Đây là yếu tố giúp bypass các cơ chế bảo mật như SmartScreen, AppLocker, "
     "WDAC (Windows Defender Application Control)."),
    ("EXE load DLL không dùng đường dẫn tuyệt đối: ",
     'Gọi LoadLibrary("name.dll") thay vì LoadLibrary("C:\\\\Windows\\\\System32\\\\name.dll"). '
     "Khi không có đường dẫn đầy đủ, Windows sử dụng DLL Search Order → có thể bị hijack."),
    ("EXE có thể chạy từ thư mục tùy ý: ",
     "Một số EXE chỉ hoạt động khi nằm trong thư mục gốc (ví dụ System32). "
     "EXE lý tưởng là loại có thể copy ra folder khác và vẫn chạy được."),
    ("DLL được load sớm (trước khi EXE làm việc chính): ",
     "DLL load trong DllMain hoặc ngay sau khi khởi động → "
     "code attacker chạy sớm, trước khi EDR kịp hook."),
]
for prefix, text in exe_conditions:
    add_bullet(text, bold_prefix=prefix)

doc.add_heading('3.2. Về phía môi trường', level=2)

env_conditions = [
    ("Quyền ghi vào thư mục mục tiêu: ",
     "Attacker cần có quyền đặt file DLL vào thư mục chứa EXE, "
     "hoặc vào thư mục có độ ưu tiên cao hơn trong search order."),
    ("DLL gốc không nằm trong KnownDLLs: ",
     "Windows cache một số DLL quan trọng trong registry key "
     "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs. "
     "Các DLL này luôn được load từ System32, không qua search order."),
    ("Không bị SxS (Side-by-Side Assembly) bảo vệ: ",
     "Một số DLL có manifest chỉ định chính xác phiên bản. "
     "DLL có SxS manifest sẽ load từ WinSxS, không qua search order thông thường."),
]
for prefix, text in env_conditions:
    add_bullet(text, bold_prefix=prefix)

doc.add_heading('3.3. Về phía DLL giả', level=2)

dll_conditions = [
    ("Export đúng các hàm mà EXE cần: ",
     "EXE gọi GetProcAddress để lấy function pointer từ DLL. "
     "Nếu DLL giả thiếu function đó, EXE sẽ crash hoặc báo lỗi."),
    ("Proxy các hàm gốc (tùy chọn): ",
     "Để EXE hoạt động bình thường (không gây nghi ngờ), DLL giả thường "
     "forward các hàm gốc sang DLL thật — kỹ thuật gọi là DLL Proxying."),
]
for prefix, text in dll_conditions:
    add_bullet(text, bold_prefix=prefix)

add_diagram_placeholder(
    'Checklist dạng flowchart: EXE signed? → Load DLL không full path? → '
    'DLL có trong KnownDLLs? → Có thể copy EXE ra folder khác?'
)

doc.add_page_break()

# ============================================================
# 4. CƠ CHẾ KỸ THUẬT
# ============================================================
doc.add_heading('4. Cơ chế kỹ thuật hoạt động', level=1)

doc.add_heading('4.1. DLL Search Order của Windows', level=2)

add_para(
    'Khi một chương trình gọi LoadLibrary("name.dll") mà không có đường dẫn đầy đủ, '
    'Windows tìm file DLL theo thứ tự sau (mặc định, khi SafeDllSearchMode bật):'
)

search_order = [
    ["1", "Thư mục chứa EXE đang chạy", "Cao nhất"],
    ["2", "System directory (C:\\Windows\\System32)", "Cao"],
    ["3", "16-bit system directory (C:\\Windows\\System)", "—"],
    ["4", "Windows directory (C:\\Windows)", "—"],
    ["5", "Current working directory", "—"],
    ["6", "Các thư mục trong biến PATH", "Thấp nhất"],
]
add_simple_table(["Thứ tự", "Vị trí tìm kiếm", "Độ ưu tiên"], search_order)

doc.add_paragraph()
add_para(
    'Điểm mấu chốt: thư mục chứa EXE có độ ưu tiên cao nhất. '
    'Nếu attacker đặt DLL giả vào đây, nó sẽ được load trước '
    'DLL thật trong System32.',
    bold=True
)

add_note(
    'Đây là lý do kỹ thuật này gọi là "Sideloading" — DLL giả nằm '
    '"bên cạnh" (side) EXE và được load nhờ search order.'
)

add_diagram_placeholder(
    'DLL Search Order — dạng bậc thang từ trên xuống, '
    'đánh dấu vị trí attacker đặt DLL giả (bước 1)'
)

doc.add_heading('4.2. Luồng tấn công DLL Sideloading', level=2)

add_para('Quy trình thực hiện kỹ thuật từ đầu đến cuối:', bold=True)

attack_flow = [
    ("Bước 1 — Reconnaissance: ",
     "Tìm EXE có chữ ký hợp lệ mà load DLL qua search order "
     "(dùng Process Monitor để theo dõi — xem mục 5)."),
    ("Bước 2 — Chuẩn bị DLL giả: ",
     "Tạo DLL có cùng tên với DLL mà EXE tìm kiếm. "
     "DLL này export các hàm cần thiết và chứa payload trong DllMain "
     "hoặc một export function."),
    ("Bước 3 — Triển khai: ",
     "Copy EXE hợp lệ + DLL giả vào cùng một thư mục (thường là "
     "thư mục writable như %APPDATA%, %TEMP%, hoặc thư mục ứng dụng)."),
    ("Bước 4 — Thực thi: ",
     "Khi EXE khởi động (do user, scheduled task, hoặc auto-start), "
     "nó tự động load DLL giả → payload chạy trong context của EXE."),
    ("Bước 5 — Hijack hoàn tất: ",
     "Code attacker chạy dưới PID của EXE hợp lệ. "
     "Process có chữ ký valid, AV/EDR khó phân biệt với hoạt động bình thường."),
]
for prefix, text in attack_flow:
    add_bullet(text, bold_prefix=prefix)

add_diagram_placeholder(
    'Luồng tấn công 5 bước — dạng sequence diagram hoặc flowchart dọc'
)

doc.add_heading('4.3. DLL Proxying — Duy trì chức năng gốc', level=2)

add_para(
    'Trong thực tế, nếu DLL giả không cung cấp các hàm mà EXE cần, '
    'EXE sẽ crash → gây nghi ngờ. Để tránh điều này, attacker dùng '
    'kỹ thuật DLL Proxying:'
)

add_para(
    '1) Đổi tên DLL thật thành tên khác (ví dụ: version.dll → version_orig.dll)\n'
    '2) DLL giả export tất cả hàm gốc, nhưng forward sang DLL thật:\n'
)

# Code block
p = doc.add_paragraph()
p.paragraph_format.left_indent = Cm(1)
code = (
    '// exports.def — Forward tất cả hàm sang DLL gốc\n'
    'EXPORTS\n'
    '    GetFileVersionInfoA = version_orig.GetFileVersionInfoA\n'
    '    GetFileVersionInfoW = version_orig.GetFileVersionInfoW\n'
    '    VerQueryValueA      = version_orig.VerQueryValueA\n'
    '    VerQueryValueW      = version_orig.VerQueryValueW\n'
    '    ; ... các hàm khác\n'
)
r = p.add_run(code)
r.font.name = 'Consolas'
r.font.size = Pt(10)

add_para(
    '3) Trong DllMain, DLL giả thực thi payload (tạo thread, inject code...)\n'
    '4) Mọi hàm API mà EXE gọi → được forward sang DLL thật → EXE hoạt động bình thường'
)

add_note(
    'DLL Proxying giúp EXE chạy bình thường, user không nhận ra bất thường, '
    'và payload âm thầm chạy ngầm.'
)

add_diagram_placeholder(
    'DLL Proxying — EXE gọi hàm → DLL giả (chạy payload + forward) → DLL thật'
)

doc.add_page_break()

# ============================================================
# 5. PHƯƠNG PHÁP TÌM EXE
# ============================================================
doc.add_heading('5. Phương pháp tìm EXE phù hợp', level=1)

add_para(
    'Để tìm EXE có chữ ký hợp lệ mà dễ bị DLL Sideloading, '
    'sử dụng Process Monitor (Procmon) của Sysinternals:'
)

doc.add_heading('Bước 1: Thiết lập Procmon filter', level=3)
add_para(
    'Mở Process Monitor, tạo filter với các điều kiện:'
)

filter_rows = [
    ["Path", "ends with", ".dll"],
    ["Result", "is", "NAME NOT FOUND"],
    ["Operation", "is", "CreateFile"],
]
add_simple_table(["Column", "Relation", "Value"], filter_rows)

doc.add_paragraph()
add_para(
    'Filter này bắt tất cả trường hợp một process tìm file DLL '
    'nhưng không tìm thấy (NAME NOT FOUND). Đây chính là các DLL '
    'có thể bị sideload.'
)

doc.add_heading('Bước 2: Chạy EXE mục tiêu', level=3)
add_para(
    'Khởi động EXE cần kiểm tra. Procmon sẽ ghi lại mọi DLL '
    'mà EXE tìm kiếm nhưng không tìm thấy trong thư mục hiện tại.'
)

doc.add_heading('Bước 3: Phân tích kết quả', level=3)
add_para('Từ danh sách kết quả, chọn DLL thỏa mãn:')
analysis = [
    'DLL được tìm trong thư mục chứa EXE (không phải System32)',
    'DLL không nằm trong KnownDLLs',
    'EXE có chữ ký số hợp lệ (kiểm tra bằng sigcheck -v)',
]
for item in analysis:
    add_bullet(item)

doc.add_heading('Bước 4: Xác minh chữ ký', level=3)

p = doc.add_paragraph()
p.paragraph_format.left_indent = Cm(1)
code = 'sigcheck -v -e "C:\\path\\to\\target.exe"'
r = p.add_run(code)
r.font.name = 'Consolas'
r.font.size = Pt(10)

doc.add_paragraph()
add_para(
    'Kiểm tra: Verified = Signed, Signing date hợp lệ, '
    'Publisher là tổ chức đáng tin cậy.'
)

add_diagram_placeholder(
    'Quy trình tìm EXE — Procmon setup → Run EXE → Filter NAME NOT FOUND → Verify signature'
)

doc.add_page_break()

# ============================================================
# 6. HAI EXE CÓ CHỮ KÝ HỢP LỆ
# ============================================================
doc.add_heading('6. Hai EXE có chữ ký hợp lệ', level=1)

doc.add_heading('6.1. WerFault.exe (Windows Error Reporting)', level=2)

info1 = [
    ["Tên file", "WerFault.exe"],
    ["Publisher", "Microsoft Corporation"],
    ["Chữ ký", "Microsoft Windows (valid, OS component)"],
    ["Vị trí mặc định", "C:\\Windows\\System32\\WerFault.exe"],
    ["DLL bị sideload", "faultrep.dll, wer.dll"],
    ["Lý do bị ảnh hưởng", "Khi copy ra thư mục khác, load faultrep.dll/wer.dll theo search order"],
]
add_simple_table(["Thuộc tính", "Giá trị"], info1)

doc.add_paragraph()
add_para('Phân tích:', bold=True)
add_para(
    'WerFault.exe là chương trình Windows Error Reporting — hiển thị dialog khi '
    'một ứng dụng bị crash và gửi crash report về Microsoft. '
    'File này có mặt trên mọi phiên bản Windows, được Microsoft ký số và tin tưởng '
    'bởi hầu hết các giải pháp bảo mật. '
    'Khi chạy, WerFault.exe load các DLL hỗ trợ như faultrep.dll và wer.dll. '
    'Trong System32, các DLL thật luôn có sẵn. Nhưng khi copy WerFault.exe ra '
    'thư mục khác (ví dụ %TEMP%), nó tìm DLL theo search order → '
    'thư mục chứa EXE được kiểm tra trước → có thể bị sideload.'
)

add_para('Kịch bản khai thác:', bold=True)
exploit1 = [
    'Copy WerFault.exe từ System32 ra thư mục writable (%TEMP%, %APPDATA%...)',
    'Đặt faultrep.dll (giả) vào cùng thư mục',
    'DLL giả proxy các export gốc sang faultrep.dll thật trong System32',
    'DllMain của DLL giả thực thi payload',
    'Process hiển thị là "WerFault.exe" — Windows component, Microsoft signed',
]
for i, step in enumerate(exploit1, 1):
    add_bullet(f'{step}')

add_note(
    'WerFault.exe được nhiều nhóm APT sử dụng (Lazarus, ScarCruft) vì nó là '
    'OS component đáng tin cậy, AV/EDR thường whitelist process này.'
)

doc.add_paragraph()

doc.add_heading('6.2. MpCmdRun.exe (Microsoft Defender)', level=2)

info2 = [
    ["Tên file", "MpCmdRun.exe"],
    ["Publisher", "Microsoft Corporation"],
    ["Chữ ký", "Microsoft Code Signing PCA (valid, anti-tamper signed)"],
    ["Vị trí mặc định", "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\<version>\\"],
    ["DLL bị sideload", "mpclient.dll"],
    ["Lý do bị ảnh hưởng", "Load mpclient.dll từ thư mục chứa EXE khi được copy ra ngoài"],
]
add_simple_table(["Thuộc tính", "Giá trị"], info2)

doc.add_paragraph()
add_para('Phân tích:', bold=True)
add_para(
    'MpCmdRun.exe là command-line tool của Windows Defender, dùng để quét virus, '
    'cập nhật signature, và quản lý Defender từ terminal. '
    'Khi chạy, nó load mpclient.dll — thư viện core của Defender engine. '
    'Trong thư mục gốc (Platform folder), DLL thật luôn có sẵn. '
    'Nhưng khi copy MpCmdRun.exe ra thư mục khác, nó vẫn tìm mpclient.dll '
    'theo search order → có thể bị sideload.'
)

add_para('Kịch bản khai thác:', bold=True)
exploit2 = [
    'Copy MpCmdRun.exe ra thư mục writable (ví dụ %TEMP%)',
    'Đặt mpclient.dll (giả) vào cùng thư mục',
    'Chạy MpCmdRun.exe → load mpclient.dll giả',
    'Payload chạy dưới context "Windows Defender" — cực kỳ đáng tin cậy',
    'Nhiều EDR whitelist process này → bypass detection',
]
for i, step in enumerate(exploit2, 1):
    add_bullet(f'{step}')

add_note(
    'Ironic: công cụ bảo mật của chính Microsoft có thể bị lợi dụng '
    'để bypass chính các cơ chế bảo mật của Windows.'
)

add_diagram_placeholder(
    'So sánh 2 EXE — bảng song song: WerFault (faultrep.dll) vs MpCmdRun (mpclient.dll)'
)

doc.add_page_break()

# ============================================================
# 7. SO SÁNH
# ============================================================
doc.add_heading('7. So sánh với các kỹ thuật liên quan', level=1)

compare_rows = [
    ["DLL Sideloading", "Đặt DLL giả cạnh EXE signed", "Không cần exploit, bypass AV", "Cần EXE phù hợp + quyền ghi"],
    ["DLL Search Order Hijack", "Đặt DLL ở vị trí search order cao hơn", "Tương tự sideloading", "Khái niệm rộng hơn"],
    ["DLL Proxying", "Forward hàm gốc + chèn payload", "EXE chạy bình thường", "Phức tạp hơn khi implement"],
    ["Process Injection", "Inject code vào process đang chạy", "Linh hoạt, không cần file", "Dễ bị EDR detect"],
    ["Data Pointer Hijack", "Ghi đè function pointer trong memory", "Rất stealth", "Cần lỗ hổng memory corruption"],
]
add_simple_table(
    ["Kỹ thuật", "Cơ chế", "Ưu điểm", "Hạn chế"],
    compare_rows
)

doc.add_paragraph()
add_para(
    'DLL Sideloading nổi bật ở sự đơn giản: không cần khai thác lỗ hổng phần mềm, '
    'chỉ cần đặt đúng file vào đúng chỗ. Đây là lý do nó được nhiều nhóm APT '
    'ưa chuộng (Turla/Kazuar, Mustang Panda, Lazarus, APT41...).',
)

doc.add_page_break()

# ============================================================
# 8. TÀI LIỆU THAM KHẢO
# ============================================================
doc.add_heading('8. Tài liệu tham khảo', level=1)

refs = [
    '[1] itm4n — "Windows DLL Hijacking (Clarified)"\n'
    '     https://itm4n.github.io/windows-dll-hijacking-clarified/',

    '[2] legacyy — "Control Flow Hijacking via Data Pointers"\n'
    '     https://www.legacyy.xyz/defenseevasion/windows/2025/04/16/control-flow-hijacking-via-data-pointers.html',

    '[3] cocomelonc — "DLL Hijacking in Practice"\n'
    '     https://cocomelonc.github.io/pentest/2021/10/12/dll-hijacking-2.html',

    '[4] wsummerhill — "DLL Sideload Proxying"\n'
    '     https://wsummerhill.github.io/redteam/2022/10/02/DLL-sideload-proxying.html',

    '[5] patchi — "DLL Proxy Framework"\n'
    '     https://patchi.fyi/blog/dll-proxy-framework',

    '[6] Microsoft — "Dynamic-Link Library Search Order"\n'
    '     https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order',

    '[7] MITRE ATT&CK — "Hijack Execution Flow: DLL Side-Loading (T1574.002)"\n'
    '     https://attack.mitre.org/techniques/T1574/002/',

    '[8] Dominik Reichel — "COMmand & Evade: Turla\'s Kazuar v3 Loader"\n'
    '     https://r136a1.dev',
]

for ref in refs:
    p = doc.add_paragraph(ref)
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.left_indent = Cm(0.5)

# ============================================================
# SAVE
# ============================================================
doc.save(OUT)
print(f"[+] {OUT}")
