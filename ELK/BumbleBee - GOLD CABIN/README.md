# BumbleBee - GOLD CABIN

Correlate Windows event logs and Sysmon data across enterprise systems using ELK to reconstruct a multi-stage cyber attack from initial access to ransomware.

## Scenario

CompliantSecure Company has fallen victim to a significant security breach initiated by a phishing email. An unsuspecting employee interacted with the malicious email, allowing the attacker to infiltrate the company's network. Leveraging this initial access, the attacker escalated privileges, gaining control over critical systems, including the Domain Controller.

This breach has resulted in substantial operational disruption, raising concerns about potential exposure or compromise of sensitive data. Your team has been assigned the critical task of investigating the incident to unravel the attack’s progression and assess the full scope of the compromise.

### **Network Diagram**

- Below is a network infrastructure diagram, showing key systems and segments.

![image.png](image.png)

## Questions

### Initial Access

#### Q1: The Mail Server logs indicate a connection was made to a suspicious domain known for malicious email activities. What was the IP address of the domain involved in this connection?

```jsx
 agent.hostname: MAIL01 and message: *smtp*
```

![image.png](image%201.png)

Phát hiện thấy một vài hoạt động SMTP kết nối thành công tới domain `emkei.cz[114.29.236.247]` 

![image.png](image%202.png)

`Emkei` có thể được sử dụng ở đây với mục đích xấu như phishing hoặc email spoofing.

#### Q2: During the initial phase of the attack, a suspicious file was downloaded via a webmail client. The file's hash can help confirm its identity and origin. Identify the SHA256 hash of the downloaded file and provide it.

Để kiểm tra file được tải vào hệ thống, ta sẽ duyệt qua Sysmon ID 11 FileCreation  và 15 FileCreateStreamHash:

![image.png](image%203.png)

Trên host IT01, `NovaSecure_Audit_Findings.iso` được ghi nhận đã được tải về ở thư mục `Downloads` của user `Administrator` 

→ `F445F806066028D621D8E6A6B949E59342C309DFEB1D517BD847F70069B1B8DD`

#### Q3: During the investigation, it was identified that a file executed by the user initiated a series of events that led to the execution of malicious code. What is the name of the file executed by the user?

```jsx
event.code: 1 and winlog.event_data.CommandLine: *NovaSecure_Audit_Findings*
```

![image.png](image%204.png)

```jsx
"C:\Program Files\7-Zip\7zG.exe" x -o"C:\Users\Administrator\Downloads\NovaSecure_Audit_Findings\" -ad -an -ai#7zMap29804:128:7zEvent11085
```

7zip đang được dùng để giải nén gì đó đến thư mục `C:\Users\Administrator\Downloads\NovaSecure_Audit_Findings\` 

Chuyển sang ID 11 để xem rõ hơn file nào được tạo ở thư mục này:

![image.png](image%205.png)

Có thể thấy file `NovaSecure_Audit_Findings.iso` được tải đầu tiên, sau đó attacker đã dùng 7zip để giải nén ra `23.dll` , `Compliance_Reports.lnk` , `Critical_Findings_Summary.pdf` 

Kiểm tra xem file nào đã được execute:

```jsx
event.code: 1 and winlog.event_data.CommandLine: (*23.dll* or *Compliance_Reports.lnk*)
```

![image.png](image%206.png)

File `23.dll` đã được thực thi với exported function `Startw` với Parent Image là `explorer.exe` , nhiều khả năng được thực thi qua file `Compliance_Reports.lnk` vừa tìm được trước đó ở trong cùng folder.

Kiểm tra ID 7 Image Loaded xem dll đã thực sự được load chưa:

![image.png](image%207.png)

Vậy `C:\Users\Administrator\Downloads\NovaSecure_Audit_Findings\23.dll` đã được load thành công.

#### Q4: Following the execution of the previous file, a file was loaded and executed by a legitimate Windows utility as part of the attack chain. What is the name of this file?

→ `23.dll`

#### Q5: The beacon spawned an instance of a specific executable. What is the name of the created process?

Vì `rundll32.exe` đã được dùng để load module `23.dll` , thử kiểm tra các process được chạy dưới ParentImage là `rundll32.exe` xem có phát hiện thêm gì không:

```jsx
event.code: 1 and winlog.event_data.ParentImage: *rundll32.exe
```

![image.png](image%208.png)

Phát hiện thấy có một process dùng 7zip để giải nén file tên `1.7z`  trong thư mục `C:\ProgramData\`

Pivot kiểm tra process trong thư mục này thì tìm thấy thêm khá nhiều thông tin hữu ích về sau:

![image.png](image%209.png)

Ngay trước các process trên attacker đã dùng `procdump64.exe` - một công cụ legitmate của sysinternals để dump các thông tin của lsass.exe với output `C:\ProgramData\doc1.dmp` sau đó nén dữ liệu đã đánh cắp vào file `doc1.7z` rồi xóa `doc1.dmp` để xóa dấu viết.

Sau đó là 2 câu lệnh tạo một tài khoản tên `sql_admin` và ngay sau đó thêm người dùng vừa tạo này vào nhóm `Administrator` 

Tuy nhiên các thông tin này vẫn chưa có gì hữu ích cho câu hỏi hiện tại, thử dò tới Windows Event 4688 Process Creation xem có phát hiện thêm gì không:

![image.png](image%2010.png)

Ta tìm được Rundll32 đã tạo một process mới tên `ImagingDevices.exe` , trùng hợp rằng đây chính là `ParentImage` của các process về Credential Dumping và Exfiltration ta đã tìm thấy trước đó.

#### Q6: On DC01, the attacker dropped a compressed archive, likely staging for malicious activities. They then executed a command to extract its contents. What was the exact command used for this operation?

Từ đầu đến giờ ta thấy attacker chủ yếu dùng 7zip để xử lý các file nén archive, ta sẽ từ manh mối này để điều tra xem có phát hiện gì ở DC01 không:

```jsx
event.code: 11 and agent.name: DC01 and winlog.event_data.TargetFilename : (*7z* or *zip*)
```

![image.png](image%2011.png)

![image.png](image%2012.png)

Tìm thấy `1.7z` , file ta tìm được trước đó đã được giải nén trong `C:\ProgramData\` , nối với process đó ta tìm được đáp án:

→ `7zr.exe x 1.7z`

### Defense Evasion

#### Q7: A process injection occurred on IT01, where a new thread was created in the target process to execute malicious code. What was the start address of the injected code within the target process?

Sysmon Event ID 8 (CreateRemoteThread) là sự kiện ghi nhận hành vi một tiến trình (process) tạo một luồng (thread) thực thi bên trong một tiến trình khác:

![image.png](image%2013.png)

![image.png](image%2014.png)

`Rundll32` đã tạo một thread mới trong process `ImagingDevices.exe` cho process injection

→ `0x000001C75CB60000` 

### Discovery

#### Q8: The attacker’s sequence of commands shows a focus on domain-specific reconnaissance on IT01. Which command was executed to explore domain trust relationships within the environment?

Tìm ID 1 với một số lệnh liên quan tới domain recon: nltest, net, …

![image.png](image%2015.png)

Thông qua beacon `ImagineDevices.exe` đã bị process injection trước đó, attacker đã lợi dụng process này đã chạy một số lệnh recon để liệt kê DC và các liên hệ domain.

#### Q9: Network scanning activity was observed across the environment on DC01, focusing on key systems with straightforward network reachability tests. Further investigation revealed that the attacker utilized a script to automate these actions. What was the name of the script used in this operation?

Tương tự như câu trên, lọc các lệnh network scan phổ biến như: ping, nmap, Test Net-Connection, …

```jsx
event.code: 1 and agent.name:DC01 and winlog.event_data.CommandLine : (*ping* or *nmap* or *arp* or *NetConnection*)
```

![image.png](image%2016.png)

Ta tìm ra được các lệnh này được chạy dưới ParentImage là `1.bat` , đây là script tự động hóa scan mà ta cần tìm.

### Credential Access

#### Q10: On IT01, The attacker dropped a tool for credential dumping during the attack. What is the full path where this tool was created on the system?

![image.png](image%2017.png)

Thông tin ta đã tìm ra được ở câu hỏi trước đó:

Attacker đã dùng `procdump64.exe` - một công cụ legitmate của sysinternals để dump các thông tin của lsass.exe với output `C:\ProgramData\doc1.dmp` sau đó nén dữ liệu đã đánh cắp vào file `doc1.7z` rồi xóa `doc1.dmp` để xóa dấu viết.

#### Q11: Timing is critical for understanding the attacker’s actions and reconstructing the sequence of events. What was the timestamp when the attacker executed the credential dumping operation?

→ `2024-12-01 21:15`

#### Q12: the attacker dropped a compression tool on IT01. What is the full path where this tool was created on the system?

Tool này đã được phát hiện trước đó:

![image.png](image%2018.png)

→ `C:\ProgramData\7zr.exe`

### Privilege Escalation

#### Q13: Due to a weak password, the attacker quickly cracked the credentials of a domain administrator account and used them to explicitly authenticate on IT01, gaining domain admin privileges. What is the username of the account whose credentials were stolen?

Ta đã biết attacker đã thực hiện credential dumping vào `2024-12-01 21:15` , giúp thu hẹp được phạm vi tìm kiếm Windows Event 4624 Đăng nhập thành công:

![image.png](image%2019.png)

Ngoài những tài khoản trông có vẻ bình thường thì xuất hiện tài khoản markw, thử điều tra sang 4648 xem có sự kiện đăng nhập bằng explict credential không:

![image.png](image%2020.png)

![image.png](image%2021.png)

Ta tìm được khá nhiều thông tin ở đây: tài khoản tên `sql_admin` chính là tài khoản mà attacker đã tự tạo và thêm vào nhóm `Administrator` 

![image.png](image%2022.png)

Nghĩa là tài khoản persistence `sql_admin` đang sử dụng credentials của `markw` để truy cập FileServer01.

### Lateral Movement

#### Q14: A specific port was used during the lateral movement from IT01 to DC01. What was the port number?

![image.png](image%2023.png)

Attacker đi vào DC01 qua đường SMB (445)

#### Q15: The malicious executable was stored in a shared location before execution. What was the full path where the executable was first created on DC01?

Tìm event 11 sau mốc thời gian attacker đã đăng nhập thành công vào DC01:

```jsx
agent.hostname : "DC01" and event.code : "11" and @timestamp > "2024-12-01T22:03:00Z" and winlog.event_data.TargetFilename : (*.exe)
```

![image.png](image%2024.png)

→ `C:\Windows\0453497.exe`

#### Q16: The attacker initiated an RDP connection to DC01 using a compromised account. What is the name of the attacker's workstation?

RDP Connection để lại logon type 10 trong Windows Event 4624:

![image.png](image%2025.png)

Xác nhận đã có kết nối, giờ để điều tra hostname của attacker thì ta chuyển sang 4776:

Event ID 4776 ghi lại quá trình xác thực thông tin đăng nhập bằng giao thức NTLM. Event này không chứa trường Logon Type (như Type 3 hay Type 10), nhưng thường xảy ra song song với Event `4624` hoặc `4625` trên máy đích. 

**Bản chất của Event ID 4776**

- Mục đích: Ghi nhận cả lần xác thực NTLM thành công lẫn thất bại.
- Nơi ghi log: Được ghi trên Domain Controller (DC) nếu dùng tài khoản domain, hoặc trên chính máy trạm/server nếu dùng tài khoản cục bộ (local account).
- Hạn chế thông tin: Chỉ hiển thị tên máy nguồn gửi yêu cầu (`Source Workstation`). Event này không cho biết địa chỉ IP nguồn, máy đích hay kiểu đăng nhập (Logon Type).

![image.png](image%2026.png)

![image.png](image%2027.png)

→ Event thu được khi đối chiếu với logon RDP thành công ở trên lúc 22:12 có workstation là `EC2AMAZ-NVLPEI1`

#### Q17: The attacker utilized the remote access tool to establish a connection to the system and performed the first interactive login using the created account for persistence. At what time did this logon occur?

Interactive login có logontype là 2, tìm event 4624:

```jsx
agent.hostname :DC01 and event.code: 4624 and sql_admin and winlog.event_data.LogonType :2
```

![image.png](image%2028.png)

→ `2024-12-01 22:25`

### Persistence

#### Q18: Performed lateral movement to DC01. To establish persistence, they installed a malicious service on DC01. What was the name of the service created on DC01?

Khi một dịch vụ (Windows Service) mới được tạo hoặc cài đặt trên hệ thống, Windows sẽ ghi nhận sự kiện này thông qua hai mã chính là Event ID 7045 (trong System Log) và Event ID 4697 (trong Security Log).

| **Tiêu chí** | **Event ID 7045** | **Event ID 4697** |
| --- | --- | --- |
| **Vị trí Log** | `Windows Logs\System` | `Windows Logs\Security` |
| **Nguồn ghi (Provider)** | Service Control Manager | Microsoft-Windows-Security-Auditing |
| **Trạng thái mặc định** | Luôn được bật mặc định trên Windows. | Cần bật chính sách **Audit Security System Extension** trong Group Policy. |
| **Thông tin tài khoản cài đặt** | Không hiển thị trực tiếp người dùng nào đã tạo dịch vụ. | Hiển thị rõ **Account Name** và **Logon ID** của người thực hiện. |
| **Thông tin dịch vụ** | Tên dịch vụ (*Service Name*), đường dẫn thực thi (*Image Path*), loại dịch vụ, kiểu khởi động. | Tên dịch vụ (*Service Name*), đường dẫn thực thi (*Service File Name*), loại dịch vụ, kiểu khởi động. |

```jsx
 event.code: 7045 and agent.hostname: DC01
```

![image.png](image%2029.png)

Service đầu tiên được tạo là `0453497` từ chính file đầu tiên mà attacker drop vào DC01 khi truy cập thành công, kèm theo đó là tạo service `AnyDesk` với StartType là `auto start` để bổ sung thêm kỹ thuật để remote vào máy.

#### Q19: To establish persistence on DC01, the attacker created a new local user account and elevated its privileges. What were the username and password set for this account?

```jsx
 event.code: 1 and agent.hostname: DC01 and @timestamp > "2024-12-01T22:00:02.758Z"
```

![image.png](image%2030.png)

Attacker tạo user tên `sql_admin` và thêm vào nhóm `Administrator` trong domain.

→ `sql_admin:P@ssw0rd!` 

#### Q20: The attacker installed a remote access tool on DC01 to enable persistent remote access and ensure continued control over the system. At what exact time was this service installed?

![image.png](image%2031.png)

Ta đã tìm được service `AnyDesk` ở câu hỏi trên, thời gian được tạo là `2024-12-01 22:17`

### Collection

#### Q21: After executing the reconnaissance script, the attacker directed their efforts toward a network folder share. Navigating through the shared directories, they stumbled upon a file that potentially contained critical information. This file was subsequently opened. What was the name of the file accessed by the attacker in this operation?

Tìm được một vài hoạt động khác của attacker sau khi chạy script `1.bat`

![image.png](image%2032.png)

Attacker đã tìm ra share của `FileServer01` , rồi truy cập được một file csv khả nghi.

→ `Admin_Passwords_v3_HASHED.csv` 

#### Q22: The attacker leveraged an RDP connection from DC01 to FileServer01 to access and collect sensitive documents. After gathering the files, the attacker used a compression utility to archive them into a single file, preparing the data for exfiltration. What was the name of the compressed file created by the attacker during this operation?

Như đã biết, attacker chủ yếu dùng 7zip cho các kĩ thuật nén file, tìm id 11 để xem có file nào được tạo không.

![image.png](image%2033.png)

Ta còn tìm được một process ghi lại attacker đã nén folder Shares thành **`Shares**.7z` , thử tìm id 11 xem folder có bị nén thành công không:

```jsx
 event.code: 11 and agent.hostname: DC01 and @timestamp > "2024-12-01T22:00:02.758Z" and *7z*
```

![image.png](image%2034.png)

Ngoài các file quen thuộc mà ta đã tìm được, ở đây còn thấy attacker đã nén 1 file tên `Firewall_rules_config.7z` - Có khả năng cao attacker đã recon được toàn bộ rules của firewall để tìm ra các hướng bypass hệ thống cho mục đích xấu, kèm theo đó là `Shares.7z` 

#### Q23: The attacker initiated an RDP connection from their workstation to **Support01** and accessed the mail server through a web browser. Using compromised credentials—reused by the domain admin for both Active Directory and the mail server—they successfully logged in. Then, the attacker downloaded a file containing potentially sensitive information from the compromised email account.

What was the name of the file downloaded by the attacker?

Trước tiên cần tìm event ID 4624 để xem attacker di chuyển vào Support01 vào lúc nào:

![image.png](image%2035.png)

Attacker đã dùng tài khoản domain admin `markw` bị compromised trước đó để đăng nhập vào Support01 với logon type 3 (Network) vào lúc `22:39`

Giờ tìm ID 15 để tìm event tải file sau khi attacker đã truy cập thành công:

```jsx
 event.code: 15 and agent.hostname: Support01 and @timestamp > "2024-12-01T22:39:24.924Z"
```

![image.png](image%2036.png)

`Accounts_Updates_1524.csv` được tải xuống bằng Google Chrome.

### Command and Control

#### Q24: Following the execution of the initial access malicious file, a network connection was established with a Command and Control (C2) server. What is the destination IP address and port to which the connection was made?

Process được attacker dùng ở initial access là `rundll32.exe` , kiểm tra id 3 xem có thiết lập nào được kết nối chứa image này không:

```jsx
 event.code: 3 and agent.hostname: IT01 and *rundll32*
```

![image.png](image%2037.png)

33 kết nối được tìm thấy với địa chỉ là `3.68.97.124:443` , port 443 Https được dùng ở đây có thể để che dấu hành vi tốt hơn.

#### Q25: The spawned process by the beacon established a network connection to another external Command-and-Control (C2) server. What is the IP address and port of the C2 server that was contacted?

Beacon là `ImagingDevices.exe` 

![image.png](image%2038.png)

Không có event 3 nào được ghi nhận, ta có thể chuyển sang Event ID 5156 ghi lại sự kiện Windows Filtering Platform (WFP) đã cho phép một kết nối mạng (The Windows Filtering Platform has permitted a connection). 

![image.png](image%2039.png)

Có tới hơn 9000 events được ghi lại, C2 được liên lạc ở đây là `18.193.157.255:443` , vậy attacker đã dùng nhiều C2 server dưới các process khác nhau, đáng chú ý là cả 2 server đều dùng port 443 Https, làm việc truy vết càng khó khăn hơn.

#### Q26: After obtaining domain admin privileges on DC01, the attacker established a network connection to an external Command-and-Control (C2) server. What was the destination IP address and port of this connection?

![image.png](image%2040.png)

Tận hơn 50.000 lần kết nối tới `3.68.27.19:443` đã được ghi lại, chứng tỏ DC01 đã bị compromised rất nặng.

### Impact

#### Q27: The attacker placed a malicious file in a shared folder accessible across the network and executed it remotely on multiple machines. What was the path from which the malicious file was executed?

Bắt id 1 theo format của đường dẫn thư mục share:

```jsx
 event.code: 1 and winlog.event_data.Image:*\\10.*exe*
```

![image.png](image%2041.png)

Địa chỉ IP `10.10.11.18` chính là **`FileServer01`** , Attacker đã execute file khả nghi `patch.exe` này thành công.

→ `\\10.10.11.18\Shares\patch.exe`

#### Q28: The malware executed across multiple machines on the network was identified as part of a well-known ransomware family. What is the name of the ransomware family associated with the malware?

![image.png](image%2042.png)

→ `D9243AF49F96C8B66715287D0DC26DBD82EAB8570D5F20629DDF9E5FE06C051C` 

![image.png](image%2043.png)

File độc hại này có detection rate cực cao và thuộc họ `ransomware.conti/mint` , attacker đã thả mã độc này vào thư mục shares của domain để tiện cho việc lây lan ransomware.

![image.png](image%2044.png)

#### Q29: A message files were dropped on the infected systems, which likely contained ransom instructions. What was the name of the message file dropped by the malware?

Tìm id 11 với image `patch.exe` :

![image.png](image%2045.png)

→ `R3ADM3.txt`

# Timeline và tái dựng chuỗi tấn công

**Ngày xảy ra sự cố:** 01/12/2024

**Môi trường:** Hệ thống Active Directory của CompliantSecure

**Máy bị xâm nhập ban đầu:** IT01

**Domain Controller:** DC01

**Máy trạm của attacker:** EC2AMAZ-NVLPEI1

## 1. Timeline chi tiết

| Thời gian | Hệ thống | Giai đoạn tấn công | Hoạt động được ghi nhận |
| --- | --- | --- | --- |
| Giai đoạn đầu | MAIL01 | Initial Access | Phát hiện kết nối SMTP đáng ngờ từ domain `emkei.cz` (`114.29.236.247`), có dấu hiệu liên quan đến hoạt động phishing hoặc email spoofing. |
| 21:02:01 | IT01 | Initial Access | File `NovaSecure_Audit_Findings.iso` được tải xuống bằng Google Chrome và lưu trong thư mục Downloads của tài khoản Administrator. |
| 21:02:21 | IT01 | Execution | File ISO được giải nén bằng 7-Zip, tạo ra `23.dll`, `Compliance_Reports.lnk` và `Critical_Findings_Summary.pdf`. |
| Sau khi giải nén | IT01 | Execution | Shortcut được cho là đã khởi chạy `rundll32.exe`, sử dụng DLL `23.dll` và gọi exported function `StartW`. |
| Sau khi thực thi payload | IT01 | Command and Control | Payload ban đầu thiết lập kết nối ra máy chủ C2 tại `3.68.97.124:443`. |
| 21:09:27 | IT01 | Defense Evasion | `rundll32.exe` tạo một remote thread bên trong process `ImagingDevices.exe`, thể hiện hành vi Process Injection (T1055). |
| 21:09–21:12 | IT01 | Command and Control / Discovery | Process beacon `ImagingDevices.exe` liên lạc với C2 tại `18.193.157.255:443` và tạo các process con để thực thi lệnh trên hệ thống. |
| 21:11:39–21:12:05 | IT01 | Discovery | Attacker thực thi `nltest /dclist:` và `nltest /domain_trusts` nhằm liệt kê Domain Controller và tìm hiểu các mối quan hệ trust trong Active Directory. |
| 21:15 | IT01 | Credential Access | Attacker sử dụng `procdump64.exe` để dump bộ nhớ LSASS vào `C:\ProgramData\doc1.dmp`. File dump sau đó được nén thành `doc1.7z` bằng `7zr.exe`, rồi file dump ban đầu bị xóa. |
| Sau 21:15 | IT01 | Credential Access / Staging | Công cụ nén `7zr.exe` được triển khai tại `C:\ProgramData\7zr.exe`, phục vụ hoạt động đóng gói dữ liệu đã thu thập. |
| 22:03–22:04 | IT01 → DC01 | Privilege Escalation / Lateral Movement | Windows Security Event ID 4648 ghi nhận việc sử dụng explicit credentials của tài khoản Domain Admin `markw` để truy cập DC01 qua SMB, TCP port 445. |
| Khoảng 22:12 | DC01 | Lateral Movement | Phát hiện hoạt động đăng nhập RDP, với workstation nguồn được xác định là `EC2AMAZ-NVLPEI1`. |
| Sau 22:00 | DC01 | Persistence | Attacker tạo tài khoản `sql_admin` với mật khẩu `P@ssw0rd!`, sau đó thêm tài khoản này vào nhóm Administrators. |
| 22:17 | DC01 | Persistence | Attacker cài đặt service độc hại `0453497` và triển khai AnyDesk làm công cụ truy cập từ xa với chế độ tự khởi động. |
| 22:25 | DC01 | Persistence | Tài khoản persistence `sql_admin` thực hiện lần đăng nhập interactive đầu tiên được ghi nhận. |
| Sau hoạt động reconnaissance | DC01 | Discovery | Attacker thực thi script `1.bat` để tự động kiểm tra khả năng kết nối đến các hệ thống quan trọng trong mạng thông qua những lệnh như `ping`. |
| Sau reconnaissance | DC01 → FileServer01 | Collection | Attacker truy cập FileServer01 thông qua RDP, duyệt các network share và mở file nhạy cảm `Admin_Passwords_v3_HASHED.csv`. |
| 22:31:31 | DC01 → FileServer01 | Collection | Event ID 4648 ghi nhận tài khoản `sql_admin` sử dụng explicit credentials của `markw` để truy cập FileServer01. |
| Trong giai đoạn thu thập dữ liệu | FileServer01 | Collection | Attacker sử dụng 7-Zip để nén dữ liệu thu thập được, tạo các archive `Shares.7z` và `Firewall_rules_config.7z`. |
| Sau 22:39 | Support01 | Collection | Attacker sử dụng tài khoản `markw` để đăng nhập vào Support01, truy cập mail server qua Google Chrome và tải file `Accounts_Updates_1524.csv` từ tài khoản email bị xâm phạm. |
| Sau khi chiếm quyền DC01 | DC01 | Command and Control | Domain Controller thiết lập kết nối ra máy chủ C2 bên ngoài tại `3.68.27.19:443`. |
| Giai đoạn triển khai ransomware | Nhiều hệ thống | Impact | Attacker thực thi `patch.exe` từ một network share được lưu trữ trên FileServer01 (`10.10.11.18`), triển khai ransomware trên nhiều máy tính trong mạng. |
| Sau khi ransomware được thực thi | Nhiều hệ thống | Impact | Mã độc được xác định thuộc họ Conti ransomware và tạo file hướng dẫn đòi tiền chuộc `R3ADM3.txt` trên các hệ thống bị nhiễm. |

## 2. Tổng hợp attack chain

Cuộc tấn công có thể được chia thành các giai đoạn chính như sau:

**1. Initial Access – Xâm nhập ban đầu**

Attacker sử dụng hoạt động email đáng ngờ để phát tán file ISO độc hại đến IT01. Người dùng tải file `NovaSecure_Audit_Findings.iso` thông qua trình duyệt Google Chrome.

**2. Execution – Thực thi mã độc**

File ISO được giải nén, tạo ra shortcut `Compliance_Reports.lnk` và DLL `23.dll`. Shortcut khởi chạy `rundll32.exe`, qua đó load DLL và gọi hàm `StartW`.

**3. Defense Evasion – Né tránh cơ chế phòng thủ**

Payload thực hiện Process Injection vào process `ImagingDevices.exe`, cho phép attacker hoạt động thông qua một process có tên giống thành phần Windows hợp pháp.

**4. Discovery – Do thám hệ thống**

Beacon thực thi các lệnh reconnaissance nhằm tìm hiểu cấu trúc Active Directory, liệt kê Domain Controller, kiểm tra domain trust relationships và quét khả năng kết nối đến các hệ thống trong mạng thông qua script `1.bat`.

**5. Credential Access – Đánh cắp thông tin xác thực**

Attacker sử dụng ProcDump để trích xuất bộ nhớ của LSASS, tạo file `doc1.dmp`, sau đó nén thành `doc1.7z` để phục vụ việc thu thập và sử dụng thông tin xác thực.

**6. Privilege Escalation – Leo thang đặc quyền**

Attacker sử dụng credential của tài khoản Domain Admin `markw` bị đánh cắp để thực hiện xác thực bằng explicit credentials và đạt được quyền truy cập đặc quyền trên các hệ thống quan trọng.

**7. Lateral Movement – Di chuyển ngang**

Attacker tận dụng SMB qua TCP port 445 và RDP để di chuyển từ IT01 sang DC01, đồng thời truy cập các hệ thống khác trong mạng doanh nghiệp.

**8. Persistence – Duy trì quyền truy cập**

Trên DC01, attacker tạo tài khoản `sql_admin`, thêm tài khoản này vào nhóm Administrators, cài đặt service `0453497` và triển khai AnyDesk với chế độ tự khởi động nhằm duy trì quyền truy cập từ xa.

**9. Collection – Thu thập dữ liệu**

Attacker sử dụng tài khoản đặc quyền để truy cập các network share trên FileServer01, thu thập những tài liệu nhạy cảm như `Admin_Passwords_v3_HASHED.csv`, sau đó nén dữ liệu thành archive. Attacker cũng truy cập mail server thông qua Support01 để tải thêm dữ liệu từ tài khoản email bị xâm phạm.

**10. Command and Control – Điều khiển từ xa**

Các kết nối đến nhiều máy chủ C2 bên ngoài được ghi nhận từ IT01 và DC01, giúp attacker duy trì khả năng giao tiếp và điều khiển các hệ thống đã xâm nhập.

**11. Impact – Gây ảnh hưởng**

Cuối cùng, attacker triển khai `patch.exe` thông qua network share trên FileServer01 để phát tán ransomware đến nhiều máy tính trong mạng. Mã độc thuộc họ Conti và tạo file `R3ADM3.txt` chứa hướng dẫn đòi tiền chuộc.

## 3. Đánh giá tổng thể sự cố

Cuộc tấn công không dừng lại ở việc xâm nhập một máy trạm thông qua phishing mà đã phát triển thành một cuộc xâm nhập trên quy mô toàn domain.

Attacker lần lượt chiếm quyền kiểm soát IT01, thực hiện credential dumping, thu thập thông tin xác thực có đặc quyền, sau đó di chuyển ngang và kiểm soát Domain Controller. Sau khi thiết lập các cơ chế duy trì truy cập, attacker tiếp tục thu thập dữ liệu từ FileServer01 và mail server trước khi triển khai ransomware trên nhiều hệ thống.

Sự cố gây ảnh hưởng đồng thời đến:

- **Tính bảo mật (Confidentiality):** Thông tin xác thực và tài liệu nội bộ có nguy cơ bị truy cập, thu thập và đánh cắp.
- **Tính toàn vẹn (Integrity):** Các hệ thống có thể bị thay đổi thông qua tài khoản đặc quyền, service độc hại và hoạt động triển khai mã độc.
- **Tính sẵn sàng (Availability):** Ransomware Conti làm gián đoạn hoạt động của nhiều máy tính trong mạng doanh nghiệp.