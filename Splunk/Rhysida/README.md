# Rhysida

## Scenario

A system administrator unknowingly submitted their credentials to a realistic phishing page disguised as a Microsoft login portal. Within hours, multiple login attempts from external sources were observed using this privileged account. Internal monitoring soon flagged unusual process activity, registry modifications, and outbound traffic to unfamiliar destinations. Remote administration tools appeared across critical systems, and event logs began vanishing. The SOC suspects a full compromise is underway—spanning initial access, persistence, lateral movement, and potentially ransomware deployment. Your task is to uncover the attacker’s path, identify persistence mechanisms, and assess the scope of data access and exfiltration.

## Questions

### Initial Access & Execution

#### Q1: What is the domain of the phishing page that captured the administrator’s credentials?

```jsx
EventCode=22 *admin*
```

![image.png](image.png)

Lọc event 22 ghi lại sự kiện phân giải DNS thì rút gọn lại còn 374 Events, trong đó tập trung chủ yếu là User `WS3\Administrator`

![image.png](image%201.png)

Theo như scenario của lab, có một admin đã truy cập vào một web làm giả Microsoft, giúp thu hẹp được phạm vi tìm kiếm hơn:

![image.png](image%202.png)

Tìm thấy `WS3\Administrator` đã phân giải DNS tới một miền với một vài typo [`microsoftoniine.ddns.net](http://microsoftoniine.ddns.net/)`   (oniine và ddns).

![image.png](image%203.png)

View Events kĩ hơn thì ta có được thời gian cụ thể là `4/20/25 10:52:07.000 AM`

Qua đó tìm được đáp án.

→ [`microsoftoniine.ddns.net`](http://microsoftoniine.ddns.net/)

#### Q2: Following an unauthorized SSH login, a file appeared on the system, likely transferred via SCP or SFTP using OpenSSH. What is the Process ID of the process that wrote the file to disk?

Vì câu hỏi này cần truy tìm file được drop vào hệ thống sau initial access, thử truy vết ID 29 vì bây giờ nếu chọn ID 11 thì số lượng Events sẽ rất lớn.

Sysmon Event ID 11 `(FileCreate)` ghi nhận mọi tệp mới được tạo hoặc ghi đè trên hệ thống, trong khi Sysmon Event ID 29 `(FileExecutableDetected)` chỉ tập trung phát hiện các tệp có cấu trúc thực thi (PE).

```jsx
EventCode=29 *openSSH*
```

![image.png](image%204.png)

May mắn tìm được event cụ thể mà ta cần.

| Thuộc tính | Giá trị |
| --- | --- |
| Event ID | `29` |
| Timestamp (UTC) | `2025-04-20 11:05:14.839` |
| Hostname | `WS3` |
| User | `WS3\Administrator` |
| Event Record ID | `9607` |

**Process thực hiện hành động**

| Field | Giá trị |
| --- | --- |
| Image | `C:\Program Files\OpenSSH\sftp-server.exe` |
| Process ID | `6936` |
| Process GUID | `{366CF9E5-D4EA-6804-3C09-00000000B203}` |

**File được ghi xuống disk**

```
C:\Users\Administrator\AppData\Local\Temp\WindowsUpdate.dll
```

→ `6936`

#### Q3: After stealing the credentials, the attacker attempted to authenticate to the system using a specific protocol. What service was used to gain initial access?

Ở đây câu hỏi chỉ đang hỏi attempted nên chưa điều tra 4624 vội, kiểm tra thử inbound của id 3

```jsx
EventCode=3 Computer=ws3 direction=inbound
| table Image src_ip dest_ip
```

![image.png](image%205.png)

**`sshd.exe`** được ghi lại lần đầu tiên vào `4/20/25 11:02:37.000 AM` có thể suy đoán rằng OpenSSH service đang hoạt động và đã bị Attacker khai thác với các lần đăng nhập được ghi lại với các ip `35.158.70.36`, `83.50.49.223`, `134.122.80.198`, `3.145.27.16` . Trong đó `35.158.70.36` chính là địa chỉ được phân giải từ tên miền [`microsoftoniine.ddns.net`](http://microsoftoniine.ddns.net/) mà ta tìm được ở câu 1.

→ `SSH`

#### Q4: Based on log analysis, what was the exact timestamp of the attacker’s first success login attempt using the compromised account?

Thông tin đã có đầy đủ ở câu hỏi trước.

→ `2025-04-20 11:02`

#### Q5: An attempt to use a deprecated download method failed. The attacker then switched to a native Windows utility to fetch their payloads. Which tool was successfully used?

Trước tiên, thử truy vết xem attacker đã làm gì với file `WindowsUpdate.dll` đã được drop thành công.

```jsx
EventCode=1 *WindowsUpdate.dll*
| table _time CommandLine ParentCommandLine
```

![image.png](image%206.png)

![image.png](image%207.png)

Những process ban đầu cho thấy attacker đang dùng `WindowsUpdate.dll` như một tool phục vụ cho remote execution.

#### **1. Initial compromise & reconnaissance (11:05–11:51)**

| Thời gian | Hoạt động | Chi tiết |
| --- | --- | --- |
| 11:05:14 | Payload xuất hiện | `sftp-server.exe` (PID 6936) liên quan đến `WindowsUpdate.dll` |
| 11:05:38 | Payload execution | `rundll32.exe WindowsUpdate.dll,Start` |
| 11:06:40 | Kiểm tra quyền | `whoami /all` |
| 11:07:40 | Thu thập thông tin máy | `systeminfo` |
| 11:11:43 | Defense evasion | Tắt Windows Defender Real-time Monitoring |
| 11:13:51 | Kiểm tra phiên đăng nhập | `quser` |
| 11:14:52 | Network discovery | `ipconfig /all` |
| 11:16:52 | Network discovery | `netstat -ano` |
| 11:18:53 | Domain discovery | `net group "Domain Users" /domain` |
| 11:19:53 | Tải công cụ | BitsAdmin tải NetScan |
| 11:29:54 | Giải nén | PowerShell `Expand-Archive` |
| 11:30:57 | Network scanning | NetScan quét `10.10.1.1–10.10.255.255` |
| 11:51:07 | Kiểm tra host | `ping 10.10.11.168` |

#### **2. Persistence & Remote Access (12:04–12:29)**

| Thời gian | Hoạt động | Chi tiết |
| --- | --- | --- |
| 12:04:08 | Persistence | Registry Run value `Windows Update Manager` |
| 12:08:08 | Download | PowerShell tải AnyDesk |
| 12:10:09 | Download | Certutil tải AnyDesk |
| 12:11:10 | Installation | Cài AnyDesk vào `Program Files (x86)` |
| 12:13–12:16 | Configuration | Thử thiết lập password AnyDesk |
| 12:27–12:29 | Configuration | Tiếp tục thực hiện lệnh `--set-password` |

#### **3. Credential Access & First Lateral Movement (12:47–13:58)**

| Thời gian | Hoạt động | Chi tiết |
| --- | --- | --- |
| 12:47:17 | Discovery | Chạy `Scan.bat` |
| 12:51:27 | Credential dumping | `svchostt.exe` chạy `sekurlsa::logonpasswords` |
| 12:56:27 | Tool acquisition | Certutil tải PsExec64.exe và đổi tên thành `rdpcliip.exe` |
| 13:01:28 | Remote execution | Dùng `rdpcliip.exe` truy cập `10.10.11.178`, thực thi `whoami` |
| 13:05:38 | Remote tool transfer | Chuyển `WindowsUpdate.dll` tới máy đích |
| 13:13–13:19 | Remote execution | Thực thi DLL qua `rundll32.exe` trên máy đích |
| 13:22–13:26 | Lateral movement | Tiếp tục copy và chạy DLL qua `10.10.11.178`, sử dụng tài khoản `rmcdaniel` |
| 13:28:31 | Defense evasion | Tắt Real-time Monitoring |
| 13:29–13:30 | Discovery | Kiểm tra Domain Users và quyền hiện tại |
| 13:33:39 | Persistence | Thiết lập lại Registry Run |
| 13:35:39 | Download | Tải AnyDesk bằng Certutil |
| 13:36:41 | Installation | Cài AnyDesk |
| 13:37:44 | Discovery | Chạy `Scan.bat` |
| 13:39:54–13:42:54 | Credential dumping | Tiếp tục chạy `sekurlsa::logonpasswords` |
| 13:58:56 | Tool execution | Chạy `BCleaner.exe -greed` |

#### **4. Active Directory Access & Data Collection (14:04–14:32)**

| Thời gian | Hoạt động | Chi tiết |
| --- | --- | --- |
| 14:04:06 | Tạo thư mục | `C:\temp_l0gs` |
| 14:05:06 | AD database access | `ntdsutil` chạy IFM, tạo bản sao tại `C:\temp_l0gs` |
| 14:06:07 | Cleanup | Xóa `C:\temp_l0gs` |
| 14:10–14:13 | Lateral movement | Copy và thực thi `WindowsUpdate.dll` trên `10.10.11.196` |
| 14:14:52 | Discovery | `whoami` |
| 14:15:52 | Data staging | Tạo `C:\Users\Public\DataBackup` |
| 14:17:52 | Data discovery | Tìm DOC, DOCX, XLS, XLSX, PDF, TXT nhỏ hơn 10 MB |
| 14:19:02 | Collection | Đọc `sensitive_files.txt`, copy tài liệu vào `DataBackup` |
| 14:21:04 | Collection | Tiếp tục thực hiện thao tác copy dữ liệu |
| 14:25:07 | Archiving | Nén `DataBackup` thành `company_data.zip` |
| 14:26:09 | Persistence | Thiết lập Registry Run trên môi trường tiếp theo |
| 14:26–14:27 | Download | Tải AnyDesk bằng Certutil |
| 14:29:11 | Installation | Cài AnyDesk từ `C:\Windows\Temp\AnyDesk.exe` |
| 14:32:17 | Discovery | Chạy `Scan.bat` |
- `C:\temp_l0gs`: được dùng trong lệnh NTDSUTIL IFM để tạo bản sao dữ liệu Active Directory, sau đó bị xóa.
- `C:\Users\Public\DataBackup`: thư mục chứa dữ liệu được thu thập để chuẩn bị exfiltration.

#### **5. Defense Evasion & Impact (14:48–14:55)**

| Thời gian | Hoạt động | Chi tiết |
| --- | --- | --- |
| 14:48:07–14:48:40 | Disable auditing | `auditpol /set /category:* /success:disable /failure:disable` |
| 14:48:40–14:49:08 | Clear logs | Xóa System log |
| 14:49:27–14:49:41 | Clear logs | Xóa Application và Security |
| 14:50:08 | Clear logs | Tiếp tục xóa Application và Security |
| 14:50:08–14:50:41 | Anti-forensics | Xóa `UsernameHint` trong Terminal Server Client Registry |
| 14:55:13–14:55:44 | Impact | Thực thi `Nbd6a7v.exe` nhiều lần |

![image.png](image%208.png)

Attacker bắt đầu với những lệnh Discovery, sau đó là tải `Netscan` bằng `bitsadmin` , `Anydesk` bằng `certutil` .

![image.png](image%209.png)

Có vẻ ban đầu Attacker thử tải Anydesk bằng powershell nhưng không thành công, sau đó đổi sang certutil để tải tool và kế tiếp là các process sử dụng Anydesk để thiết lập truy cập remote.

→ `certutil`

### Persistence & Defense Evasion

#### Q6: To maintain persistence, the attacker created a registry value with a legitimate-sounding name. What is the name of the registry value used for persistence?

Tiếp tục với query trước, tìm được:

![image.png](image%2010.png)

Attacker tạo một Registry value giả danh Windows Update Manager, nhưng thực chất cấu hình Windows chạy:

```jsx
rundll32.exe WindowsUpdate.dll,Start
```

→ `Windows Update Manager`

#### Q7: To evade detection, the attacker executed a command to disable endpoint protection. What command was used to weaken real-time monitoring?

Thử decrypt lệnh powershell được mã hóa Base64:

![image.png](image%2011.png)

![image.png](image%2012.png)

```jsx
Set-MpPreference -DisableRealtimeMonitoring $true
```

Lệnh `Set-MpPreference -DisableRealtimeMonitoring $true` là lệnh PowerShell dùng để tắt tính năng Real-time protection của trình diệt virus Microsoft Defender trên Windows.

#### Q8: The attacker disabled system auditing entirely. What command-line utility was used to achieve this?

![image.png](image%2013.png)

Có thể thấy attacker đã sử dụng **`auditpol.exe`**. Lệnh này vô hiệu hóa việc ghi nhận cả các sự kiện thành công lẫn thất bại trên tất cả các danh mục, qua đó xóa bỏ dấu vết kiểm tra đối với mọi hoạt động hệ thống được giám sát.

#### Q9: Log records indicate several event categories were erased from the system. What logs did the attacker clear to cover their tracks?

![image.png](image%2014.png)

**`wevtutil.exe`** là một công cụ dòng lệnh hợp pháp của Windows dùng để quản lý nhật ký sự kiện và cấu hình nhật ký. Công cụ này thường được quản trị viên sử dụng để bảo trì, nhưng kẻ tấn công cũng có thể lợi dụng nó để xóa dấu vết xâm nhập.

Mỗi lệnh đều theo mẫu **`wevtutil cl <LogName>`**, trong đó **`cl`** là viết tắt của “clear log” (xóa nhật ký). Các nhật ký bị nhắm đến gồm **`Application`**, **`Security`** và **`System`** — những nhật ký Windows cốt lõi ghi lại hoạt động của người dùng và hệ thống, các sự kiện xác thực cũng như tương tác ở cấp nhân hệ điều hành.

Nhật ký **`Security`** đặc biệt quan trọng vì ghi lại các sự kiện liên quan đến bảo mật, chẳng hạn như lần đăng nhập, thay đổi chính sách và kết quả kiểm tra. Xóa nhật ký này sẽ loại bỏ dấu vết của các lần xác thực thất bại và hành vi leo thang đặc quyền. Nhật ký **`System`** chứa thông báo từ các dịch vụ và trình điều khiển hệ thống; việc xóa nhật ký này cản trở quá trình truy tìm sự cố dịch vụ hoặc các thay đổi cấu hình. Cuối cùng, nhật ký **`Application`** lưu trữ sự kiện từ các ứng dụng và có thể chứa manh mối về hành vi của mã độc hoặc việc sử dụng các công cụ bên thứ ba đáng ngờ. Bằng cách xóa các nhật ký này, kẻ tấn công đã sử dụng một chiến thuật chống điều tra số phổ biến nhằm gây khó khăn cho việc ứng phó sự cố và điều tra pháp chứng.

### Credential Access & Privilege Escalation

#### Q10: A credential-dumping utility was executed to extract browser-stored credentials. What is the SHA256 hash of the malicious binary used?

![image.png](image%2015.png)

Kiểm tra thêm một lúc tìm thấy một tool lạ được dùng `BCleaner.exe` ngay trước khi Attacker tạo một directory tên `temp_l0gs` với nhiều khả năng dùng để chứa các thông tin dump được.

Kiểm tra id 29 thì tìm được SHA-256 của file: `8E7A80FFC582E238F3828383594D9039C99157FA1313ABA58237CDAE3013FE69`

![image.png](image%2016.png)

![image.png](image%2017.png)

Dò hash trên virustotal thì thấy được đây là một tool trojan stealer.

#### Q11: While expanding control over the network, a file containing dumped credentials was created. What is the name of the file used to store the stolen credentials?

![image.png](image%2018.png)

Ngay trước khi tool Bcleaner được chạy, quan sát được lệnh có cấu trúc rất giống với mimikatz.

```jsx
`C:\Windows\system32\cmd.exe /C svchostt.exe "privilege::debug" "sekurlsa::logonpasswords" "exit" > %%LOCALAPPDATA%%\Temp\credentials.txt`
```

Để ý kĩ `svchostt.exe` dư 2 chữ “t” ở đây dùng để giả mạo `svchost.exe` của Windows, nhiều khả năng attacker đã đổi tên `mimikatz.exe` thành `svchostt.exe` nhằm dump credential trên máy đang bị tấn công, sau đó đưa output vào file `credentials.txt` 

#### Q12: A failed credential dumping attempt triggered security alerts. What is the **`ProcessId`** of the process that performed this failed action?

Tiếp tục điều tra, phát hiện một tiến trình `ntdsutil` — tiện ích quản trị hợp pháp dùng để quản lý Active Directory.

![image.png](image%2019.png)

Lệnh được sử dụng trong trường hợp này nhằm tạo bản sao lưu đầy đủ của phiên bản NTDS bằng phương pháp Install From Media (IFM). Bản sao lưu này bao gồm tệp NTDS.dit, registry hive SYSTEM và các dữ liệu liên quan khác - những thành phần nhạy cảm thường bị nhắm đến trong các vụ xâm nhập domain controller. 

Thử kiểm tra xem có sự kiện tạo file id 11 nào trong `C:\temp_l0gs` không:

![image.png](image%2020.png)

Không tìm thấy Events nào, nhiều khả năng commandline ở trên đã fail.

→ PID của tiến trình đã điều tra: `3516`

#### Q13: To restrict access to the remote session, the attacker configured a password. What password was set for the remote tool?

![image.png](image%2021.png)

AnyDesk là phần mềm điều khiển máy tính và thiết bị từ xa (remote desktop) 

→ `Rhys1d@2025!`

### Lateral Movement & Command and Control

#### Q14: During lateral movement, the attacker used a service-based technique to execute commands on remote systems. What MITRE sub-technique did they use?

![image.png](image%2022.png)

Trong trường hợp này, kẻ tấn công ngụy trang việc sử dụng **`PsExec`** dưới **`rdpcliip`** nhằm giảm khả năng bị phát hiện bằng cách khiến nó trông giống tên dịch vụ hoặc tiến trình hợp pháp. Cách làm này phù hợp với MITRE ATT&CK sub-technique **`T1569.002: System Services: Service Execution`**. Theo MITRE, kỹ thuật này liên quan đến việc lạm dụng Windows Service Control Manager để thực thi lệnh hoặc payload, thông qua việc tạo dịch vụ mới hoặc thao tác với các dịch vụ hiện có.

Windows Service Control Manager (**`services.exe`**) thường được dùng để khởi động, dừng và quản lý các dịch vụ hệ thống. Những công cụ như **`sc.exe`**, **`Net`** và **`PsExec`** tương tác với thành phần này để quản lý dịch vụ cục bộ hoặc từ xa. Đối tượng tấn công sử dụng các công cụ này để thực thi mã tùy ý dưới vỏ bọc của các thao tác dịch vụ hợp pháp, giúp né tránh các giải pháp bảo mật và duy trì hoạt động bí mật.

Trong tình huống này, việc kẻ tấn công dùng **`PsExec`** dưới một tên có vẻ vô hại cho thấy họ muốn giảm khả năng phát sinh cảnh báo trong khi thực hiện mã từ xa. Kiểu thực thi dựa trên dịch vụ này không chỉ hỗ trợ lateral movement mà còn có thể phục vụ leo thang đặc quyền và duy trì hiện diện, nếu dịch vụ được cấu hình để chạy với quyền cấp hệ thống hoặc tiếp tục hoạt động sau khi khởi động lại.

Vì vậy, MITRE sub-technique mà kẻ tấn công đã sử dụng là **`T1569.002: System Services: Service Execution`**, thuộc nhóm chiến thuật Execution. 

#### Q15: To establish ongoing access, a command and control beacon was deployed. What is the IP address of the C2 server the system communicated with?

Bây giờ thử khoanh vùng tìm id 3 với process rộng hơn là `rundll32.exe` 

![image.png](image%2023.png)

→ `3.70.203.137`

#### Q16: A remote access tool was dropped on the system, allowing full remote control. What is the name of this tool?

→ `Anydesk.exe`

#### Q17: After establishing the remote access session, the attacker issued a command to retrieve system-specific identifiers. What argument was passed to the tool?

```jsx
EventCode=1 *anydesk*
| table _time CommandLine ParentCommandLine
```

![image.png](image%2024.png)

Tham số `--get-id` dùng để lấy mã định danh AnyDesk (ID gồm 9-10 chữ số).

### Exfiltration

#### Q18: Sensitive documents were collected and saved in a public directory. What is the full file path of the text file used to store this staged data?

Attackers thường stage data trong các directory dễ truy cập trước exfiltration. thử tìm events liên quan tới C:\Users\Public\

```jsx
EventCode=1 *C:\\Users\\Public*
| stats count by CurrentDirectory CommandLine
```

![image.png](image%2025.png)

→ `C:\Users\Public\sensitive_files.txt`

#### Q19: The attacker compressed the collected data into a single archive file for extraction. What is the name of the archive file?

Quay về lại với chuỗi process từ `WindowsUpdate.dll` 

```jsx
EventCode=1 *WindowsUpdate.dll*
| table _time CommandLine ParentCommandLine
```

![image.png](image%2026.png)

Ngay trước và sau process có liên quan tới `sensitive_files.txt` mà ta vừa tìm ra vừa rồi, có 2 lệnh powershell được mã hóa rất khả nghi, tiến hành giải mã.

![image.png](image%2027.png)

![image.png](image%2028.png)

Hai command này thể hiện hai bước liên tiếp trong giai đoạn **Data Collection & Archiving**: thu thập tài liệu nhạy cảm và nén chúng thành một archive để chuẩn bị đưa ra khỏi hệ thống.

```
Get-Content C:\Users\Public\sensitive_files.txt |
ForEach-Object {
    Copy-Item $_ C:\Users\Public\DataBackup\ -ErrorAction SilentlyContinue
}
```

| Thành phần | Ý nghĩa |
| --- | --- |
| `Get-Content` | Đọc nội dung file `sensitive_files.txt` |
| `ForEach-Object` | Lặp qua từng dòng trong file |
| `$_` | Đường dẫn file ở dòng hiện tại |
| `Copy-Item` | Sao chép file |
| `DataBackup\` | Thư mục đích |
| `-ErrorAction SilentlyContinue` | Bỏ qua lỗi, không hiển thị thông báo lỗi |

**Bản chất:** `sensitive_files.txt` chứa danh sách đường dẫn tài liệu được tìm thấy trước đó. Attacker đọc từng đường dẫn rồi copy các file tương ứng vào `DataBackup`.

```
Compress-Archive `
-Path C:\Users\Public\DataBackup `
-DestinationPath C:\Users\Public\company_data.zip
```

| Thành phần | Ý nghĩa |
| --- | --- |
| `Compress-Archive` | Cmdlet dùng để nén dữ liệu |
| `-Path` | Thư mục chứa dữ liệu cần nén |
| `-DestinationPath` | Đường dẫn và tên archive đầu ra |

Kết quả dự kiến:

```
C:\Users\Public\
├── sensitive_files.txt
├── DataBackup\
│   ├── document1.docx
│   ├── report.xlsx
│   ├── financial.pdf
│   └── ...
└── company_data.zip
```

#### Q20: A ransomware payload was deployed to cause maximum damage. What is the name of the malicious executable launched during the final stage of the attack?

![image.png](image%2029.png)

`Nbd6a7v.exe` là file cuối cùng được ghi nhận từ các process có liên quan tới `WindowsUpdate.dll` , rất nhiều khả năng đây là file để thực thi ransomware impact.

#### Q21: Instead of dropping a typical ransom note, the attacker left behind a uniquely named file. What is the name of the note that was dropped?

Kiểm tra id 11 xem `Nbd6a7v.exe` có sinh ra gì không:

```jsx
EventCode=11 *Nbd6a7v.exe*
| stats count by file_name
```

![image.png](image%2030.png)

Hơn 10.000 sự kiện ghi lại `Nbd6a7v.exe`  đã tạo hoặc ghi đè files.

![image.png](image%2031.png)

Ransomware này đã đổi phần lớn files trong hệ thống thành `CriticalBreachDetected.pdf`

#### Q22: After compromising the domain controller, the attacker stored tools in a sensitive location. What is the full path of the directory used for staging their tools?

![image.png](image%2032.png)

Như đã tìm thấy trước đó, **`C:\Windows\system32\Nbd6a7v.exe`**

Vị trí này có ý nghĩa vì một số lý do. Thứ nhất, **`C:\Windows\System32`** là thư mục cốt lõi của Windows, dành cho các tệp và chương trình quan trọng của hệ điều hành. Thư mục này được bảo vệ bằng các quyền nâng cao và thông thường người dùng tiêu chuẩn không thể sửa đổi. Việc đặt một tệp thực thi trái phép tại đây là dấu hiệu rõ ràng cho thấy có thể đã xảy ra leo thang đặc quyền và can thiệp trực tiếp vào các thành phần hệ thống.

Việc tập kết công cụ độc hại trong **`System32`** cũng giúp kẻ tấn công trà trộn mã độc giữa các tệp Windows hợp pháp, giảm khả năng bị phát hiện. Ngoài ra, thực thi từ thư mục này có thể khiến mã độc được tin cậy hơn hoặc tránh kích hoạt các cơ chế phòng vệ dựa trên heuristic vốn chú ý đến chương trình chạy từ thư mục tạm hay đường dẫn do người dùng tạo.

Điều này cho thấy mức độ xâm nhập nghiêm trọng và xác nhận rằng attacker đã đạt được quyền cấp hệ thống. Do đó, cần nhanh chóng ứng phó sự cố và phân loại pháp chứng để ngăn chặn mối đe dọa cũng như đánh giá khả năng lây lan sang các hệ thống khác.