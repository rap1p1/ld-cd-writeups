# RansomHub Lab

## Scenario

On October 19, 2025, the SOC team detected anomalous RDP authentication patterns on a public-facing workstation, including hundreds of failed login attempts followed by successful authentications from an unknown external IP address. The IT team reported that several critical systems became unavailable approximately two days after the initial alerts, with files appearing encrypted and ransom notes discovered on affected machines.

Initial triage reveals suspicious tool executions, unauthorized service installations, and unusual network connections to external IP addresses. The timeline suggests a multi-stage incident with escalating impact over a 48-hour period.

You have been provided with disk forensic artifacts and Splunk logs from the affected systems. Your mission is to reconstruct the complete attack chain, identify compromised accounts, and determine the full scope of the incident including any data exfiltration that occurred before the ransomware execution.

## Questions

### Initial Access

#### **Q1: During the initial reconnaissance phase, the threat actor conducted a password spray attack against a publicly exposed RDP host, attempting numerous authentication combinations before successfully breaching the perimeter. What is the IP address of the external threat actor that orchestrated this initial RDP password spray campaign?**

Đặc trưng của tấn công password spray là xuất hiện nhiều lượt đăng nhập thành công trong 1 khoảng thời gian rất ngắn, dò trước 4624:

```jsx
index=* EventCode=4624 host=PC01 IpAddress!="-"
| table _time host IpAddress TargetUserName
```

![image.png](image.png)

Xuất hiện 6 lượt đăng nhập thành công trên PC01 với IP ngoại `18.195.184.4` vào `2025-10-19 23:49:28` 

```jsx
index=* EventCode=4625 host=PC01 IpAddress=18.195.184.4
| table _time host IpAddress TargetUserName
```

![image.png](image%201.png)

Để confirm thì dò đăng nhập thất bại 4625 với IP này thì ta tìm được trước khi đăng nhập thành công, attacker đã thử mật khẩu rất nhiều trên tài khoản `jwhitaker`

#### **Q2: The password spray attack successfully compromised multiple accounts without triggering lockout policies. How many user accounts were compromised during this attack?**

→ `6`

#### **Q3: After compromising multiple accounts, the attacker selected one for post-exploitation activities. Which account was primarily used for lateral movement?**

6 tài khoản bị compromised là:

| 2025-10-19 23:49:37 | PC01 | 18.195.184.4 | `jrobinson` |
| --- | --- | --- | --- |
| 2025-10-19 23:49:34 | PC01 | 18.195.184.4 | `gshea` |
| 2025-10-19 23:49:31 | PC01 | 18.195.184.4 | `nschwartz` |
| 2025-10-19 23:49:26 | PC01 | 18.195.184.4 | `croberts` |
| 2025-10-19 23:49:20 | PC01 | 18.195.184.4 | `jwhitaker` |
| 2025-10-19 23:49:13 | PC01 | 18.195.184.4 | `tfox` |

```jsx
index=* EventCode=4624 user IN (jrobinson,
gshea,
nschwartz,
croberts,
jwhitaker,
tfox) earliest=10/20/2025:23:49:37
| table _time host IpAddress user TargetUserName
| dedup TargetUserName
```

![image.png](image%202.png)

`tfox` và `jwhitaker` được sử dụng để lateral movement sang `DC01`

#### **Q4: The threat actor later connected to the compromised host from a different IP address to maintain access. What IP address was used to access the compromised account via RDP?**

RDP thường để lại LogonType=10

```jsx
index=* EventCode=4624 user IN (jrobinson,
gshea,
nschwartz,
croberts,
jwhitaker,
tfox) earliest=10/20/2025:23:49:37 LogonType=10
| table _time IpAddress TargetUserName
```

![image.png](image%203.png)

Ngoài IP nội bộ thì attacker đã RDP vào user `tfox` bằng IP `54.93.231.126`

### Discovery

#### **Q5:** The threat actor downloaded a third-party network scanning utility to map the internal network infrastructure and identify potential targets. What is the filename of this initial network scanning tool?

```jsx
source=*sysmon* EventCode=1 host=PC01 earliest=10/20/2025:02:22:37 Image!=*winlogbeat* Image!=*packetbeat* user=*tfox*
| table _time CommandLine ParentCommandLine
```

![image.png](image%204.png)

`C:\Users\tfox\Downloads\Advanced_IP_Scanner_2.5.4594.1.exe` được tải xuống bằng `msedge`

#### **Q6:** A second network scanning utility was deployed for detailed service discovery. What is the name of this second tool?

![image.png](image%205.png)

→ `netscan`

#### **Q7:** The threat actor utilized the secondary scanning tool to perform targeted port enumeration on critical systems. How many ports were scanned on the PC01 workstation during this reconnaissance phase?

Dò id 3 với Image=netscan.exe

```jsx
source=*sysmon* EventCode=3 host=PC01 earliest=10/20/2025:02:22:37 Image!=*winlogbeat* Image!=*packetbeat* user=*tfox* Image=*netscan*
```

![image.png](image%206.png)

| **Values** | Count | % |
| --- | --- | --- |
| [135](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=0&latest=&q=search%20source%3D*sysmon*%20EventCode%3D3%20host%3DPC01%20earliest%3D10%2F20%2F2025%3A02%3A22%3A37%20Image!%3D*winlogbeat*%20Image!%3D*packetbeat*%20user%3D*tfox*%20Image%3D*netscan*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798465292.388#) | 10 | 25% |
| [3389](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=0&latest=&q=search%20source%3D*sysmon*%20EventCode%3D3%20host%3DPC01%20earliest%3D10%2F20%2F2025%3A02%3A22%3A37%20Image!%3D*winlogbeat*%20Image!%3D*packetbeat*%20user%3D*tfox*%20Image%3D*netscan*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798465292.388#) | 10 | 25% |
| [445](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=0&latest=&q=search%20source%3D*sysmon*%20EventCode%3D3%20host%3DPC01%20earliest%3D10%2F20%2F2025%3A02%3A22%3A37%20Image!%3D*winlogbeat*%20Image!%3D*packetbeat*%20user%3D*tfox*%20Image%3D*netscan*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798465292.388#) | 10 | 25% |
| [80](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=0&latest=&q=search%20source%3D*sysmon*%20EventCode%3D3%20host%3DPC01%20earliest%3D10%2F20%2F2025%3A02%3A22%3A37%20Image!%3D*winlogbeat*%20Image!%3D*packetbeat*%20user%3D*tfox*%20Image%3D*netscan*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798465292.388#) | 7 | 17.5% |
| [22](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=0&latest=&q=search%20source%3D*sysmon*%20EventCode%3D3%20host%3DPC01%20earliest%3D10%2F20%2F2025%3A02%3A22%3A37%20Image!%3D*winlogbeat*%20Image!%3D*packetbeat*%20user%3D*tfox*%20Image%3D*netscan*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798465292.388#) | 1 | 2.5% |
| [443](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=0&latest=&q=search%20source%3D*sysmon*%20EventCode%3D3%20host%3DPC01%20earliest%3D10%2F20%2F2025%3A02%3A22%3A37%20Image!%3D*winlogbeat*%20Image!%3D*packetbeat*%20user%3D*tfox*%20Image%3D*netscan*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798465292.388#) | 1 | 2.5% |
| [88](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=0&latest=&q=search%20source%3D*sysmon*%20EventCode%3D3%20host%3DPC01%20earliest%3D10%2F20%2F2025%3A02%3A22%3A37%20Image!%3D*winlogbeat*%20Image!%3D*packetbeat*%20user%3D*tfox*%20Image%3D*netscan*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798465292.388#) | 1 | 2.5% |

#### **Q8:** During network share enumeration, the scanning tool created a specific file to validate write permissions on discovered SMB shares. What is the name of this file that confirmed write access to network shares?

Tìm ID 11 của toàn bộ hệ thống trong khoảng thời gian ngắn netscan thực hiện giao tiếp mạng để scan:

```jsx
source=*sysmon* EventCode=11 earliest=10/20/2025:09:12:37 latest=10/20/2025:09:25:37 Image!=*winlogbeat* Image!=*packetbeat* TargetFilename!=*Microsoft*
|table _time Image TargetFilename
```

![image.png](image%207.png)

Xuất hiện file lạ `delete.me` xuất hiện trên nhiều máy trong cùng một thời gian.

#### **Q9:** After successfully mapping network shares, the threat actor began accessing sensitive documents on the file server. What is the filename of the first document that the threat actor accessed from the file server?

```jsx
source=*sysmon* EventCode=1 earliest=10/20/2025:09:14:37  host=FILESERVER CommandLine=*.pdf* OR CommandLine=*doc*
| table _time CommandLine ParentCommandLine
| reverse
```

![image.png](image%208.png)

→ `IT_Security_Policy.pdf`

### Credential Access

#### **Q10:** The threat actor deployed a specialized credential dumping utility designed to extract stored passwords from various Windows credential stores. What is the name of this credential harvesting tool?

```jsx
source=*sysmon* EventCode=1 earliest=10/20/2025:09:14:37  host=FILESERVER CommandLine!=*Microsoft* CommandLine!=*update*
| table _time CommandLine ParentCommandLine
| reverse
```

![image.png](image%209.png)

→ `CredentialsFileView.exe`

### Command and Control

#### **Q11:** The threat actor established persistent command and control channel by installing legitimate RMM agent on one of the compromised hosts. What are the names of the executables for the two RMM tools installed as services?

```jsx
EventCode=7045 earliest=10/20/2025:09:14:37
| table host ServiceName ImagePath
```

![image.png](image%2010.png)

![image.png](image%2011.png)

![image.png](image%2012.png)

→ `AteraAgent.exe, SRService.exe`

### Execution

#### **Q12:** To evade detection and silently execute data exfiltration commands, the threat actor created a VBScript file that would run processes without displaying command prompt window. What is the name of this VBScript file?

```jsx
EventCode=1 CommandLine=*.vbs*
| table _time host CommandLine ParentCommandLine
```

![image.png](image%2013.png)

#### **Q13:** The VBS script served as a wrapper to execute a batch script containing the actual exfiltration tool configuration and command parameters. What is the filename of this batch script executed by the VBS script?

![image.png](image%2014.png)

`nocmd.vbs` chạy trung gian để che dấu hộp thoại cmd prompt khi `rcl.bat` được chạy.

### Exfiltration

#### **Q14:** For data exfiltration, the threat actor deployed a legitimate cloud synchronization tool commonly abused by ransomware operators to transfer stolen data. What is the name of this exfiltration utility?

Truy vết từ GUID của process rcl.bat:

```jsx
user=*tfox* earliest="10/20/2025:23:34:30" host=FILESERVER   *{c73af8d8-c996-68f6-7c32-000000005200}*
```

![image.png](image%2015.png)

`INFY\tfox` đã thực hiện thao tác SetValue trên nhánh BAM của Windows Registry. Registry object có tham chiếu đến executable `rclone.exe` nằm trong thư mục `ProgramData\Veeam`.

#### **Q15:** The network traffic analysis revealed that data exfiltration occurred to a specific external IP address. What is the destination IP address used for data exfiltration?

```jsx
user=*tfox* earliest="10/20/2025:23:34:30" host=FILESERVER EventCode=3 Image=*rclone*
```

![image.png](image%2016.png)

→ [`18.185.121.245`](https://95978f01-a3dd-431e-b9b2-8e9428d4af5b.cyberdefenders.network/en-US/app/search/search?earliest=1761003926.000&latest=1761003926.001&q=search%20user%3D*tfox*%20earliest%3D%2210%2F20%2F2025%3A23%3A34%3A30%22%20host%3DFILESERVER%20EventCode%3D3%20Image%3D*rclone*&display.page.search.mode=smart&dispatch.sample_ratio=1&display.general.type=events&sid=1798467809.585#)

#### **Q16:** The exfiltration tool was configured to use a specific network protocol for secure file transfer. What protocol was utilized for the data exfiltration process?

![image.png](image%2017.png)

→ `sftp`

### Persistence

#### **Q17:** The threat actor changed multiple user account passwords to maintain persistence. What is the new password that was set for all compromised user accounts?

```jsx
source=*sysmon* EventCode=1 earliest=10/20/2025:09:14:37 CommandLine!=*Microsoft* CommandLine!=*update* Image=*net* host=DC01
| table _time CommandLine ParentCommandLine
| reverse
```

![image.png](image%2018.png)

→ `asRanHub@#5862!#@`

### Impact

#### **Q18:** The threat actor deployed the ransomware payload through the established RMM channel, dropping an executable file and executing it to initiate the encryption process across the domain infrastructure. What is the filename of this ransomware executable deployed and run via the RMM tool?

```jsx
index=* host=BACKUP Image="*SRManager*"
| table _time, host, EventID, Image, TargetFilename
```

![image.png](image%2019.png)

Sysmon ID 2 ghi lại sự kiện liên quan tới Image `SRManager` , tiến trình từ RMM channel ta tìm được ở `BACKUP` , trong đó `amd64.exe` đáng chú ý hơn

Sysmon Event ID 2 là sự kiện File creation time changed, được ghi lại khi một tiến trình cố tình chỉnh sửa `CreationTime`của một tệp tin trên hệ thống.

```jsx
host=BACKUP Image="*amd64.exe*" EventCode=11
| table _time, host, EventID, Image, TargetFilename
```

![image.png](image%2020.png)

`amd64.exe` tạo ra hàng loạt file tống tiền ransomware `HOW_TO_DECRYPT.txt`

#### **Q19:** Analysis of execution artifacts indicates the ransomware binary was executed multiple times. What is the timestamp of the first ransomware execution attempt?

```jsx
EventCode=1 CommandLine=*amd64.exe* source=*sysmon*
| table _time, host user CommandLine ParentCommandLine
```

![image.png](image%2021.png)

→ `2025-10-21 02:08`

#### **Q20:** The ransomware propagated via SMB with a unique filename on each host. What is the filename of the ransomware executable that was executed on the file server?

```jsx
source=*sysmon* EventCode=1 earliest=10/20/2025:09:14:37  host=FILESERVER CommandLine!=*Microsoft* CommandLine!=*update*
| table _time CommandLine ParentCommandLine
| reverse
```

![image.png](image%2022.png)

![image.png](image%2023.png)

→ `LQBEvT.exe`

## Tổng quan timline

| Thời gian (UTC) | Máy bị ảnh hưởng | Hoạt động tấn công | Bằng chứng / Dấu hiệu liên quan |
| --- | --- | --- | --- |
| **2025-10-19 23:49:13 – 23:49:37** | PC01 | **Initial Access – RDP Password Spraying:** Attacker thực hiện chiến dịch password spray nhằm vào máy chủ RDP được công khai ra Internet. | IP bên ngoài `18.195.184.4`; hơn 1.200 sự kiện đăng nhập thất bại (4625), sau đó là các lần đăng nhập thành công (4624) trên 6 tài khoản: `tfox`, `gshea`, `nschwartz`, `croberts`, `jwhitaker` và `jrobinson`. |
| **2025-10-20 07:52 trở đi** | PC01 | **Duy trì truy cập – RDP Re-entry:** Attacker sử dụng một IP bên ngoài khác để truy cập trở lại hệ thống, tránh phụ thuộc vào hạ tầng ban đầu. | Các sự kiện đăng nhập RDP thành công (4624, LogonType 10) từ IP `54.93.231.126`, chủ yếu nhắm đến tài khoản `tfox`. |
| **2025-10-20 08:43:25** | PC01 | **Discovery – Trinh sát mạng:** Attacker tải Advanced IP Scanner để khảo sát hệ thống mạng nội bộ. Sau đó, công cụ thứ hai là Netscan được triển khai để thực hiện việc dò tìm dịch vụ và cổng mạng chi tiết hơn. | `Advanced_IP_Scanner_2.5.4594.1.exe`, tiếp theo là `netscan.exe`. Xác định được 7 cổng được quét trên PC01: 22, 80, 88, 135, 443, 445 và 3389. |
| **2025-10-20 – Giai đoạn Discovery** | Nhiều máy trong hệ thống | **Network Share Enumeration – Liệt kê tài nguyên chia sẻ:** Attacker kiểm tra các SMB share được phát hiện nhằm xác định những tài nguyên có quyền ghi. | Sysmon Event ID 11 ghi nhận file `delete.me` được tạo trong `C:\Windows\` trên nhiều máy, bao gồm PC01, PC02, DC01, FILESERVER và BACKUP. |
| **2025-10-20 12:07:42** | FILESERVER | **Collection – Thu thập dữ liệu:** Attacker bắt đầu truy cập các tài liệu nhạy cảm trên máy chủ file bằng tài khoản đã bị chiếm quyền. | Tài liệu đầu tiên được xác định là `IT_Security_Policy.pdf`, tiếp theo là `Project_Status_Report.pdf` vào lúc 12:08:22. |
| **2025-10-20 – Giai đoạn Credential Access** | PC01 | **Credential Access – Thu thập thông tin xác thực:** Attacker thực thi một công cụ chuyên dụng nhằm trích xuất mật khẩu được lưu trữ trong các kho thông tin xác thực của Windows. | `CredentialsFileView.exe`, được thực thi dưới tài khoản `tfox`. |
| **2025-10-20 13:16 – 13:19** | BACKUP | **Command and Control – Thiết lập kênh điều khiển từ xa:** Hai công cụ quản trị từ xa hợp pháp (RMM) được cài đặt dưới dạng Windows Service nhằm duy trì quyền truy cập vào hệ thống. | `AteraAgent.exe` (Atera) và `SRService.exe` (Splashtop). Hoạt động cài đặt được ghi nhận qua Windows Event ID 7045. |
| **2025-10-20 23:34:36 – 23:34:37** | FILESERVER | **Execution – Chuẩn bị thực thi lệnh đánh cắp dữ liệu:** Attacker khởi chạy một VBScript đóng vai trò trung gian để thực thi âm thầm batch script chứa các lệnh đánh cắp dữ liệu. | `wscript.exe` thực thi `nocmd.vbs`, sau đó script này gọi `cmd.exe` để chạy `rcl.bat`. |
| **2025-10-20 23:34 trở đi** | FILESERVER | **Exfiltration – Đánh cắp và truyền dữ liệu ra ngoài:** Batch script thực thi `rclone.exe` từ thư mục được ngụy trang thành phần mềm sao lưu Veeam nhằm chuyển dữ liệu đến máy chủ bên ngoài. | IP đích `18.185.121.245`; cổng đích 443; giao thức truyền dữ liệu được xác định là SSH/SFTP. |
| **2025-10-20 23:45:26** | FILESERVER | **Dấu vết thực thi – Hoạt động Registry liên quan đến rclone:** Một Registry Value thuộc cơ chế BAM được cập nhật, tham chiếu đến executable rclone đã được đặt trên hệ thống. | Sysmon Event ID 13; process `cmd.exe` (PID 11608), tài khoản `INFY\tfox`; Registry object chứa đường dẫn tham chiếu đến `C:\ProgramData\Veeam\rclone.exe`. |
| **2025-10-20 – Trước khi triển khai ransomware** | DC01 | **Persistence – Duy trì quyền kiểm soát:** Attacker thay đổi mật khẩu của nhiều tài khoản domain đã bị chiếm quyền nhằm ngăn quản trị viên hợp pháp giành lại quyền kiểm soát hệ thống. | Process creation logs ghi nhận các lệnh `net1 user <username> <password> /domain`. |
| **2025-10-21 01:30:36** | BACKUP | **Ransomware Staging – Chuẩn bị triển khai ransomware:** Thành phần thuộc RMM Splashtop thay đổi thời gian khởi tạo (CreationTime) của một executable từng được sử dụng trong giai đoạn trinh sát. | Sysmon Event ID 2; process thực hiện là `SRManager.exe`; file mục tiêu `netscan.exe`. |
| **2025-10-21 02:07:13** | BACKUP | **Impact – Triển khai ransomware:** Payload ransomware được đặt vào thư mục ProgramData thông qua kênh điều khiển RMM đã thiết lập trước đó. | File `C:\ProgramData\amd64.exe`, được ghi vào hệ thống thông qua tiến trình thuộc Splashtop RMM. |
| **2025-10-21 02:08** | BACKUP | **Impact – Thực thi ransomware:** File ransomware được thực thi lần đầu, đánh dấu thời điểm bắt đầu giai đoạn phá hoại hệ thống. | Sysmon Event ID 1; executable `amd64.exe`, được khởi chạy thông qua `explorer.exe`. |
| **2025-10-21 02:08:15 – 02:18:35** | BACKUP và các hệ thống khác | **Impact – Mã hóa dữ liệu và né tránh phòng thủ:** Ransomware tạo các ghi chú đòi tiền chuộc, đồng thời thực hiện những hành vi cản trở quá trình khôi phục và điều tra, bao gồm xóa Volume Shadow Copies và xóa nhật ký sự kiện. | File `HOW_TO_DECRYPT.txt`, các tiến trình `vssadmin.exe`, `wevtutil.exe` và những dấu vết thực thi liên quan. |
| **2025-10-21 – Giai đoạn lan truyền ransomware** | PC01, PC02, DC01, FILESERVER | **Lateral Propagation – Lan truyền qua mạng nội bộ:** Ransomware lan truyền thông qua SMB và được thực thi dưới các tên file ngẫu nhiên khác nhau trên từng máy. | File ransomware được thực thi trên FILESERVER mang tên `LQBEvT.exe`. |

## Tổng kết sự cố

Kết quả điều tra cho thấy đây là một cuộc tấn công ransomware gồm nhiều giai đoạn, bắt đầu từ chiến dịch RDP Password Spraying có nguồn gốc từ IP bên ngoài `18.195.184.4`. Sau khi chiếm quyền thành công 6 tài khoản người dùng, attacker chuyển sang sử dụng một IP khác (`54.93.231.126`) và chủ yếu sử dụng tài khoản `tfox` để duy trì quyền truy cập từ xa và thực hiện các hoạt động hậu khai thác.

Tiếp theo, attacker tiến hành trinh sát mạng nội bộ, liệt kê các SMB share có quyền ghi, truy cập tài liệu nhạy cảm và thu thập thông tin xác thực được lưu trữ trên hệ thống. Để thiết lập kênh điều khiển từ xa lâu dài, hai công cụ RMM hợp pháp là Atera và Splashtop được cài đặt dưới dạng Windows Service trên máy chủ BACKUP.

Trước khi triển khai ransomware, attacker chuẩn bị hoạt động đánh cắp dữ liệu trên FILESERVER thông qua chuỗi thực thi gồm VBScript và batch script (`nocmd.vbs` → `rcl.bat` → `rclone.exe`). Dữ liệu được chuyển đến IP bên ngoài `18.185.121.245` bằng giao thức SFTP qua cổng 443. Attacker đồng thời thay đổi mật khẩu các tài khoản đã bị chiếm quyền nhằm cản trở quá trình khôi phục quyền kiểm soát của quản trị viên.

Cuối cùng, payload ransomware `amd64.exe` được triển khai lên máy chủ BACKUP thông qua kênh RMM đã thiết lập trước đó và được thực thi lần đầu vào **02:08 ngày 21/10/2025 (UTC)**. Sau đó, ransomware lan truyền qua SMB đến các hệ thống khác trong domain, sử dụng tên executable được tạo ngẫu nhiên, trong đó có `LQBEvT.exe` trên FILESERVER. Hậu quả là nhiều hệ thống bị mã hóa dữ liệu và xuất hiện các thông báo đòi tiền chuộc.