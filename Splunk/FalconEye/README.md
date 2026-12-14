# FalconEye

## Scenario

As a SOC analyst, you aim to investigate a security breach in an Active Directory network using Splunk SIEM solution to uncover the attacker's steps and techniques while creating a timeline of their activities. The investigation begins with network enumeration to identify potential vulnerabilities. Using a specialized privilege escalation tool, the attacker exploited an unquoted service path vulnerability in a specific process.

Once the attacker had elevated access, the attacker launched a DCsync attack to extract sensitive data from the Active Directory domain controller, compromising user accounts. The attacker employed evasion techniques to avoid detection and utilized a pass-the-hash (pth) attack to gain unauthorized access to user accounts. Pivoting through the network, the attacker explored different systems and established persistence.

Throughout the investigation, tracking the attacker's activities and creating a comprehensive timeline is crucial. This will provide valuable insights into the attack and aid in identifying potential gaps in the network's security.

![image.png](image.png)

## Questions

#### **Q1:** Which account did the attacker use for the **initial pass-the-hash logon** (LogonType 9, seclogo)?

Trong Windows Security Event Logs (đặc biệt là Event ID 4624), `seclogo` là tên định danh của dịch vụ Secondary Logon (`seclogon`) khi nó thực hiện khởi tạo một phiên đăng nhập mới, thường đi kèm với LogonType 2 (Interactive) hoặc 9 (NewCreadentials).

Dịch vụ này cho phép người dùng chạy một tiến trình hoặc ứng dụng dưới quyền của một tài khoản khác (thông qua lệnh `runas` hoặc tùy chọn *Run as a different user*) mà không cần phải đăng xuất khỏi phiên hiện tại.

Sự xuất hiện của `seclogo` kết hợp với Logon Type 9 là dấu hiệu đặc trưng của kỹ thuật Pass-the-Hash (PtH) hoặc Overpass-the-Hash (sử dụng các công cụ như Mimikatz, Rubeus). Kẻ tấn công tạo một phiên đăng nhập giả và chèn NTLM hash hoặc Kerberos ticket vào phiên đó để di chuyển ngang (Lateral Movement) sang các máy khác trong mạng.

```jsx
EventCode=4624 Logon_Type=9 *seclogo*
| table _time SubjectUserSid TargetUserName
```

![image.png](image%201.png)

→ `Abdullah-work\HelpDesk`

#### **Q2:** What is the name of the compromised machine?

![image.png](image%202.png)

→ `CLIENT02`

#### **Q3:** Which AD enumeration tool's PowerShell script did the attacker run on CLIENT02 (per the 4104 ScriptBlockText logs)?

```jsx
EventCode=4104 OR EventCode=4103 host=CLIENT02 *hound*
| table _time ScriptBlockText
```

![image.png](image%203.png)

`SharpHound` là tool thực hiện AD enumeration, `BloodHound` là tool phân tích dữ liệu enumeration để tìm các quan hệ nguy hiểm và đường dẫn tấn công (attack paths).

**Q4:** The attacker used an Unquoted Service Path to escalate privileges. What is the name of the vulnerable service?

```jsx
EventCode=1 host=CLIENT02 *sc create*
```

![image.png](image%204.png)

```jsx
sc create "Monitoring service" binpath= "C:\Program Files\Basic Monitoring\Automate-Basic-Monitoring.exe" 
```

```
"C:\Program Files\Basic Monitoring\Automate-Basic-Monitoring.exe"
```

Trong command tạo service, đường dẫn được đặt trong dấu ngoặc kép.

Tuy nhiên, dấu ngoặc kép này chỉ dùng để phân tách argument khi `sc.exe` nhận lệnh. Chúng không được lưu lại như dấu ngoặc bao quanh giá trị `ImagePath` trong cấu hình service.

Giá trị được lưu có thể trở thành:

```
C:\Program Files\Basic Monitoring\Automate-Basic-Monitoring.exe
```

Đây chính là vấn đề: đường dẫn chứa khoảng trắng nhưng không được quote.

Khi Windows khởi chạy service, nó có thể thử phân giải những đường dẫn ứng viên theo thứ tự:

![image.png](image%205.png)

Nếu attacker có quyền ghi vào `C:\`, họ có thể đặt một file độc hại tên `Program.exe` tại đó.

Khi service khởi động, Windows có thể chạy file này thay vì executable dự kiến.

Để chứng minh thì ta sẽ tìm Sysmon ID 1 để xem CommandLine dùng process này trỏ đến Image nào:

```jsx
EventCode=1 host=CLIENT02 *Automate-Basic-Monitoring.exe*
| table CommandLine Image
```

![image.png](image%206.png)

Vậy attacker đã plant trước một executable tên `C:\program.exe` để lợi dụng lỗ hổng service này.

→ `Automate-Basic-Monitoring.exe`

**Q5:** What is the SHA256 of the executable that escalates the attacker's privileges?

![image.png](image%207.png)

→ `8ACC5D98CFFE8FE7D85DE218971B18D49166922D079676729055939463555BD2`

**Q6:** When did the attacker download **fun.exe**?

```jsx
EventCode=1 host=CLIENT02 *fun.exe*
```

![image.png](image%208.png)

→ `2023-05-10 05:08`

**Q7:** What Mimikatz command did the attacker execute to perform the DCSync attack?

```jsx
host=CLIENT02 *mimikatz*
```

![image.png](image%209.png)

`fun.exe` ở đây chính là `mimikatz.exe` đã được đổi tên lại, nhờ vào trường OriginalFileName mà ta có thể tìm được process mình cần. 

- **`lsadump::dcsync`**: Module của Mimikatz dùng để giả lập một Domain Controller (DC) và gửi yêu cầu đồng bộ hóa (replication) dữ liệu qua giao thức MS-DRSR (Directory Replication Service Remote Protocol) nhằm trích xuất thông tin xác thực mà không cần đăng nhập trực tiếp hay dump bộ nhớ `lsass.exe` trên DC.
- **`/user:Abdullah-work\Administrator`**: Mục tiêu bị trích xuất là tài khoản `Administrator` thuộc domain `Abdullah-work` (kết quả trả về sẽ bao gồm NTLM hash, lịch sử mật khẩu và các khóa Kerberos của tài khoản này).

→ `lsadump::dcsync /user:Abdullah-work\Administrator` 

**Q8:** What is the original name of **fun.exe**?

→ `mimikatz.exe`

**Q9:** The attacker performed the Over-Pass-The-Hash technique. What is the AES256 hash of the account he attacked?

Kỹ thuật Over-Pass-The-Hash thường để lại event 4768 - Kerberos TGT request, với cấu hình yếu là mã hóa ticket bằng RC4-HMAC hay là 0x17

```jsx
EventCode=4768 0x17
```

![image.png](image%2010.png)

Attacker đã thực hiện kĩ thuật thành công với user `Abdullah-work\Mohammed` 

```jsx
Mohammed AES256
```

![image.png](image%2011.png)

```jsx
C:\Users\HelpDesk\Microsoft-Update.exe" asktgt /user:Mohammed /aes256:facca59ab6497980cbb1f8e61c446bdbd8645166edd83dac0da2037ce954d379 /opsec /createnetonly:C:\Windows\System32\cmd.exe /show
```

Có đặc điểm của Rubeus, một công cụ chuyên thao tác với Kerberos trên Windows, nhưng đã được đổi tên thành `Microsoft-Update.exe` để ngụy trang.

Mục đích chính của lệnh là yêu cầu Kerberos TGT (Ticket Granting Ticket) cho tài khoản `Mohammed` bằng AES256 key, đồng thời tạo một logon session riêng để sử dụng với `cmd.exe`.

**Q10:** What service did the attacker abuse to access the Client03 machine as Administrator?

Tìm process trên CLIENT02 có liên quan tới CLIENT03:

```jsx
host=CLIENT02 CLIENT03 EventCode=1
```

![image.png](image%2012.png)

```jsx
C:\Users\HelpDesk\Microsoft-Update.exe" s4u /user:Client02$ /aes256:0a87dfe150dc1da194b965a620e2acd94aea917185c7bb6731aa323470f357d9 /msdsspn:http/Client03 /impersonateuser:Administrator
```

Lần này attacker sử dụng Rubeus với chức năng `s4u` để impersonate tài khoản Administrator thông qua Kerberos delegation, với mục tiêu truy cập service `HTTP` trên CLIENT03.

Điểm quan trọng là attacker không sử dụng AES256 key của Administrator. Họ sử dụng key của computer account `CLIENT02$` để yêu cầu ticket đại diện cho Administrator.

S4U gồm hai cơ chế quan trọng:

- **S4U2Self:** Service yêu cầu KDC cấp Service Ticket đại diện cho một user, nhưng ticket được cấp cho chính service đó.
- **S4U2Proxy:** Service sử dụng ticket từ bước trước để yêu cầu KDC cấp một Service Ticket đến backend service khác, dưới danh tính user được impersonate.

Rubeus có thể kết hợp cả hai trong một lệnh `s4u` 

![image.png](image%2013.png)

**Q11:** The Client03 machine spawned a new process when the attacker logged on remotely. What is the process name?

```jsx
host=CLIENT03 EventCode=1 earliest="05-10-2023 06:18:04"
| table _time CommandLine ParentCommandLine
```

![image.png](image%2014.png)

Có 2 lệnh whoami và hotstname được chạy với tiến trình cha là `wsmprovhost.exe`

`wsmprovhost.exe` (Windows Remote Management Provider Host) là tiến trình hệ thống của Windows nằm tại `C:\Windows\System32\wsmprovhost.exe`, chịu trách nhiệm lưu trữ và xử lý các phiên làm việc từ xa qua WinRM.

**Q12:** The attacker compromises the **it-support** account. What was the logon type?

```jsx
EventCode=1 it-support AES256
```

![image.png](image%2015.png)

```jsx
C:\Users\HelpDesk\Microsoft-Update.exe" asktgt /user:it-support /aes256:e1545adafb17d4e61b66a6ecc189718aed4ad3e5c3382ea08575a499ed231428 /opsec /createnetonly:C:\Windows\System32\cmd.exe /show /ptt
```

Đây là một lệnh Rubeus `asktgt` để lấy Kerberos TGT cho tài khoản `it-support`, sau đó inject ticket vào một logon session riêng được tạo bằng `createnetonly` 

```jsx
EventCode=4624 Logon_Type=9 host=CLIENT02 
| table _time LogonProcessName SubjectUserName TargetUserName TargetOutboundUserName ProcessName LogonType
```

![image.png](image%2016.png)

**Q13:** What ticket name did the attacker generate to access the parent DC as Administrator?

```jsx
host=CLIENT02 ticket EventCode=1
| table CommandLine ParentCommandLine Description
```

![image.png](image%2017.png)

```jsx
C:\Users\HelpDesk\Better-to-trust.exe" "kerberos::golden /user:Administrator /domain:Abdullah.Ali.Alhakami /sid:S-1-5-21-1316629931-576095952-2750207263 /sids:S-1-5-21-2314577697-1335098093-3289815499-519 /rc4:8a1a8ab21f32a13a8d83254d33448424 service:krbtgt /target:Ali.Alhakami /ticket:trust-test2.kirbi
```

Đây là cú pháp của Mimikatz module `kerberos::golden`.

Nó cho thấy hoạt động tạo Kerberos Golden/Silver/Trust ticket tùy thuộc các tham số và cấu hình domain.

SafetyKatz là một công cụ credential dumping dựa trên Mimikatz, thuộc bộ công cụ GhostPack của SpecterOps.

Nó kết hợp hai thành phần:

- Mimikatz: thực hiện các chức năng trích xuất và phân tích credential của Windows.
- .NET PE Loader: nạp mã Mimikatz vào bộ nhớ thay vì phải chạy một file Mimikatz độc lập theo cách thông thường.

Đây là cú pháp của **Mimikatz module** `kerberos::golden`.

Nó cho thấy hoạt động tạo Kerberos Golden/Silver/Trust ticket tùy thuộc các tham số và cấu hình domain.

Các tham số quan trọng:

- `/user:Administrator`: impersonate Administrator.
- `/domain:Abdullah.Ali.Alhakami`: child domain.
- `/sids:...-519`: bổ sung SID RID 519, tương ứng Enterprise Admins của parent domain.
- `/target:Ali.Alhakami`: parent domain.
- `/ticket:trust-test2.kirbi`: tên file ticket được tạo.

## **Tổng quan timeline**

Cuộc tấn công bắt đầu khi attacker sử dụng kỹ thuật **Pass-the-Hash (PtH)** để đăng nhập vào hệ thống bằng tài khoản `Abdullah-work\HelpDesk`. Windows Security Event ID 4624 ghi nhận một phiên đăng nhập có `LogonType 9` và `LogonProcessName = seclogo`, cho thấy attacker đã tạo một logon session mới sử dụng thông tin xác thực thay thế. Máy tính bị compromise ban đầu được xác định là **CLIENT02**.

Sau khi có foothold trên CLIENT02, attacker tiến hành **Active Directory enumeration** bằng SharpHound PowerShell script nhằm thu thập thông tin về domain, user, group và các quan hệ phân quyền trong Active Directory.

Tiếp theo, attacker thực hiện privilege escalation thông qua lỗ hổng **Unquoted Service Path**. Hai service `Automation security monitoring tasks` và `Monitoring service` được đăng ký với cùng ImagePath trỏ đến `C:\Program Files\Basic Monitoring\Automate-Basic-Monitoring.exe`. Do đường dẫn được lưu trong cấu hình service không có dấu ngoặc kép bao quanh, Windows có thể phân giải nhầm sang executable `C:\program.exe` do attacker chuẩn bị trước. File này có SHA256 là `8ACC5D98CFFE8FE7D85DE218971B18D49166922D079676729055939463555BD2`. Các lần thực thi dưới quyền SYSTEM được ghi nhận vào ngày 09/05/2023 lúc 12:25:36, 12:25:45 và ngày 10/05/2023 lúc 04:57:36.

Ngày **10/05/2023 lúc 05:08**, attacker tải xuống `fun.exe`. Thông qua trường `OriginalFileName`, file này được xác định có tên gốc là `mimikatz.exe`. Attacker sử dụng Mimikatz để thực hiện **DCSync**, cụ thể bằng lệnh `lsadump::dcsync /user:Abdullah-work\Administrator`, nhằm yêu cầu Domain Controller cung cấp thông tin xác thực của tài khoản Administrator thông qua cơ chế replication của Active Directory.

Sau đó, attacker tiếp tục khai thác thông tin xác thực và các cơ chế xác thực Kerberos. Bằng kỹ thuật **Over-Pass-the-Hash**, attacker sử dụng AES256 key của tài khoản `Mohammed` thông qua Rubeus (`Microsoft-Update.exe`) để yêu cầu TGT và tạo một logon session riêng bằng `createnetonly`.

Để di chuyển ngang sang CLIENT03, attacker tiếp tục sử dụng Rubeus với chức năng **S4U**. Computer account `CLIENT02$` được sử dụng để impersonate `Administrator` và yêu cầu Service Ticket cho SPN `HTTP/CLIENT03` thông qua S4U2Self và S4U2Proxy. Sau khi truy cập từ xa vào CLIENT03, tiến trình `wsmprovhost.exe` được khởi chạy và tạo ra các tiến trình con thực hiện lệnh `whoami` và `hostname`, cho thấy dấu hiệu của hoạt động remote PowerShell thông qua Windows Remote Management (WinRM).

Trong các hoạt động tiếp theo, attacker tiếp tục compromise tài khoản `it-support` bằng Rubeus `asktgt`, sử dụng AES256 key để yêu cầu TGT. Lệnh có thêm tham số `/ptt`, cho phép inject ticket vào logon session được tạo bằng `createnetonly`. Hoạt động này được liên kết với phiên đăng nhập có Logon Type 9.

Cuối cùng, attacker hướng đến **parent domain `Ali.Alhakami`**. Thông qua executable `Better-to-trust.exe`, được sử dụng với cú pháp Mimikatz `kerberos::golden`, attacker tạo một trust ticket với danh tính `Administrator` của child domain `Abdullah.Ali.Alhakami`, đồng thời bổ sung SID `S-1-5-21-2314577697-1335098093-3289815499-519`, tương ứng với nhóm Enterprise Admins của parent domain. Ticket được tạo có tên `trust-test2.kirbi`, với mục tiêu sử dụng quyền delegation/trust giữa child domain và parent domain để truy cập tài nguyên cấp cao hơn.

**Kết luận**

Chuỗi tấn công cho thấy attacker đã kết hợp nhiều kỹ thuật để mở rộng quyền kiểm soát trong môi trường Active Directory:

- **Initial Access / Credential Abuse:** Pass-the-Hash với tài khoản HelpDesk.
- **Discovery:** Active Directory enumeration bằng SharpHound.
- **Privilege Escalation:** Khai thác Unquoted Service Path trên CLIENT02 để thực thi mã độc dưới quyền SYSTEM.
- **Credential Access:** Sử dụng Mimikatz thực hiện DCSync để trích xuất thông tin xác thực Administrator.
- **Defense Evasion:** Đổi tên các công cụ như Mimikatz và Rubeus thành `fun.exe`, `Microsoft-Update.exe` và sử dụng `Better-to-trust.exe`.
- **Lateral Movement:** Over-Pass-the-Hash, Kerberos S4U và WinRM để truy cập CLIENT03 dưới danh tính Administrator.
- **Persistence / Credential Abuse:** Tiếp tục sử dụng các tài khoản và Kerberos ticket để duy trì khả năng truy cập.
- **Domain Trust Abuse:** Tạo `trust-test2.kirbi` nhằm mở rộng quyền truy cập từ child domain sang parent domain.

Cuộc điều tra cho thấy một workstation bị compromise có thể trở thành bàn đạp để attacker leo thang đặc quyền, thu thập credential, di chuyển ngang và cuối cùng hướng đến việc kiểm soát các tài nguyên quan trọng trong toàn bộ Active Directory forest.