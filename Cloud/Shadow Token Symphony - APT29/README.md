# Shadow Token Symphony - APT29

## Scenario

InfiniteTechSolutions recently experienced suspicious activity in their Azure environment. Using Microsoft Sentinel, the security team detected unusual login patterns, unauthorized service installations, and anomalous API calls targeting their Microsoft Graph endpoint. Multiple user accounts appear to have been compromised, and there are signs of privilege escalation and persistent access mechanisms being established. The incident occurred in July 2025, with activities spanning across various systems including workstations and cloud services.

![image.png](image.png)

Your objective is to use Microsoft Sentinel to analyze the provided logs, identifying the attack timeline, compromised accounts, malicious activities, and persistence mechanisms used by the attacker.

## Questions

### Initial Reconnaissance & Machine Compromise

#### **Q1:** Analyze the Windows Event logs to identify the scope of initial reconnaissance activities. How many distinct computer names experienced login failures?

Table `Event_CL` chứa logs của Windows Event:

```json
Event_CL 
| where EventID == "4625"
| extend
    TargetUser = extract('<Data Name="TargetUserName">(.*?)</Data>', 1, EventData),
    IPAddress = extract('<Data Name="IpAddress">(.*?)</Data>', 1, EventData),
    Host = extract('<Data Name="WorkstationName">(.*?)</Data>', 1, EventData)
| summarize count() by Computer
```

![image.png](image%201.png)

#### **Q2:** During the initial compromise phase, which machine appears to be the primary target based on the volume of failed authentication attempts?

→ **`ITWS01`** ghi lại nhiều lần đăng nhập thất bại nhất (17).

#### **Q3:** Investigate service installation activities on the compromised machine. What is the name of the suspicious service that was installed?

```json
Event_CL 
| where EventID == "7045"
| where Computer == "ITWS01"
```

![image.png](image%202.png)

```json
A service was installed in the system.  Service Name:  c316a11 Service File Name:  \\127.0.0.1\ADMIN$\c316a11.exe Service Type:  user mode service Service Start Type:  demand start Service Account:  LocalSystem
```

#### **Q4:** Examine the service installation event more closely. Which privileged account was used to install the malicious service on the target machine?

![image.png](image%203.png)

→ `ITWS01/infinitetechadmin`

### Password Spray Attack Detection & Analysis

#### **Q5:** Following the initial compromise, the attacker launched a password spray attack against Azure AD. How many total failed authentication attempts were recorded in the Azure sign-in logs after the service installation?

Thời gian service được cài đặt là **`2025-07-01T19:10:24Z`**

```json
SigninLogs_CL 
| where ResultSignature contains "fail" and ResultType == "50126"
| where createdDateTime > datetime(2025-07-01T19:10:24Z)
```

![image.png](image%204.png)

Trong sự kiện đăng nhập FAILURE, có 2 ResultType: `50053` và `50126` 

| ResultType | Ý nghĩa |
| --- | --- |
| **50126** | Invalid username or password |
| **50053** | Account locked hoặc IP bị chặn |

→ `63`

#### **Q6:** During the password spray attack, some accounts became locked due to repeated failed attempts. Which user accounts were affected by account lockouts?

```json
SigninLogs_CL 
| where ResultSignature contains "fail" and ResultType == "50053"
```

→ `Sarah Miles, Alice Jones`

#### **Q7:** Create an incident rule and set the **`authenticationThreshold`** to the correct value, then analyze the attack pattern. How many unique IP addresses were involved in the password spray attack?

![image.png](image%205.png)

Một tài khoản nếu bị đăng nhập sai quá 5 lần sẽ bị khóa đăng nhập.

```json
SigninLogs_CL
| where todatetime(CreatedDateTime) > datetime(2025-07-01T19:10:24Z)
| where ResultType in ("50053", "50126")
| where isnotempty(IPAddress)
| distinct IPAddress
```

![image.png](image%206.png)

→ `52`

#### **Q8:** Determine the exact timestamp when the attackers achieved their first successful authentication after initiating the password spray attack.

```json
let susUser = 
SigninLogs_CL
| where todatetime(CreatedDateTime) > datetime(2025-07-01T19:10:24Z)
| where ResultType in ("50053", "50126")
| where isnotempty(IPAddress)
| distinct UserDisplayName;
SigninLogs_CL
| order by CreatedDateTime desc
| where UserDisplayName  in (susUser)
```

![image.png](image%207.png)

`maya.wilson@infinitechsolutions.xyz` là tài khoản bị xâm nhập thành công từ chuỗi password spray trên.

→ `2025-07-01 19:21`

#### **Q9:** Identify which user account was successfully compromised during the password spray attack.

→ `Maya Wilson`

#### **Q10:** Examine the technical details of the successful compromise. What User-Agent string was recorded, providing insights into the attacker's browser and operating system?

```json
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36 Edg/138.0.0.0 OS/10.0.14393
```

### Token Manipulation & Authentication Persistence

#### **Q11:** Analyze the non-interactive authentication method used by the attackers. What type of authentication token was leveraged for maintaining access?

```json
AADNonInteractiveUserSignInLogs_CL 
| where CreatedDateTime > datetime(2025-07-01T19:10:24Z)
| where UserPrincipalName == "maya.wilson@infinitechsolutions.xyz"
```

![image.png](image%208.png)

![image.png](image%209.png)

#### **Q12:** Calculate the time interval between the initial successful compromise and the first non-interactive authentication event. How many minutes elapsed between these two events?

Lần đầu tài khoản bị compromised là `2025-07-01T19:21:19` , non-interactive authentication event là `2025-07-01T19:25:20` , cách nhau khoảng 4 phút.

#### **Q13:** Investigate privilege escalation patterns in the non-interactive authentication logs. Which additional privileged user account shows suspicious non-interactive authentication activity after the initial compromise?

![image.png](image%2010.png)

Ngoài `Maya Wilson`, còn xuất hiện các hoạt động của tài khoản `Tom Clakson` với cùng user-agent và IPAddress.

### Lateral Movement & Reconnaissance Activities

#### **Q14:** Examine Microsoft Graph API activity logs for reconnaissance behaviors. From which IP address were Graph API queries targeting user enumeration initiated?

```json
MicrosoftGraphActivityLogs_CL 
| project OperationName, UserPrincipalName, IPAddress, Roles, RequestUri
```

![image.png](image%2011.png)

```json
Application.Read.All Application.ReadWrite.OwnedBy GroupMember.Read.All IdentityRiskyUser.Read.All MS-Application.Update.OwnedBy Organization.Read.All SecurityAlert.ReadWrite.All SecurityIncident.Read.All SecurityIncident.ReadWrite.All ServicePrincipal.Create Team.Create TeamMember.ReadWriteNonOwnerRole.All TeamSettings.ReadWrite.All TeamsTab.Create TeamsTab.ReadWriteForTeam.All ThreatIntelligence.Read.All User.Read.All
```

→ `48.211.64.27`

#### **Q15:** Identify the specific Graph API endpoint that was queried to perform bulk user enumeration with delta synchronization capabilities.

![image.png](image%2012.png)

→ `/beta/users/microsoft.graph.delta()` 

Đây là Microsoft Graph **Users Delta Query**.

Chức năng hợp pháp:

- Theo dõi user mới được tạo.
- Phát hiện user bị cập nhật.
- Phát hiện user bị xóa.
- Đồng bộ những thay đổi thay vì phải tải lại toàn bộ danh sách user mỗi lần.

Trong bối cảnh lab, attacker có thể sử dụng endpoint này để:

1. Thu thập danh sách user trong tenant.
2. Theo dõi các thay đổi trong danh sách user.
3. Tiếp tục truy vấn bằng `$deltatoken` để lấy những thay đổi kể từ lần đồng bộ trước.

#### **Q16:** Analyze reconnaissance activities from alternative IP addresses. Besides user enumeration, what other component was targeted for reconnaissance from a different IP address?

![image.png](image%2013.png)

`GET /v1.0/organization/{organizationId}` cho phép đọc thông tin của tổ chức (tenant) đang được xác thực.

Thông tin có thể bao gồm:

- Organization ID.
- Tên tổ chức (`displayName`).
- Verified domains.
- Địa chỉ, quốc gia và thông tin liên hệ.
- Các thuộc tính liên quan đến tenant.

→  `organization`

### Establishing Automated Persistence

#### **Q17:** Investigate Azure resource abuse for persistence mechanisms. What is the name of the Azure Automation account that was compromised and repurposed by the attackers?

```json
AzureDiagnostics_CL 
| where ResourceType contains "auto"
```

![image.png](image%2014.png)

→ `DAILYCHECKER`

#### **Q18:** Examine the malicious automation components created within the compromised account. What is the name of the runbook that was established for persistent access?

![image.png](image%2015.png)

→ `UsersReminders`

#### **Q19:** Analyze the scheduling mechanism for the malicious automation. What is the name of the schedule that was linked to ensure regular execution of the malicious runbook?

→ `DailyUsersReminder`

### Privilege Escalation & Administrative Access

#### **Q20:** Several hours after the initial compromise, attackers performed a significant privilege escalation action. What specific administrative operation was executed to expand their access rights?

```json
AuditLogs_CL 
| where Identity contains "clark" or Identity contains "maya"
```

![image.png](image%2016.png)

→ `Add owner to application` , `[{"displayName": "InfinivaultApp", "modifiedProperties": [], "id": "9999-8888"}]`

Attacker thêm `Tom.clarkson@infinitechsolutions.xyz` làm owner của `InfinivaultApp`. Người được thêm làm owner có thể quản lý ứng dụng trong phạm vi quyền sở hữu, tạo điều kiện duy trì quyền kiểm soát ứng dụng.

#### **Q21:** Identify the target of the privilege escalation activity. Which user account was granted elevated permissions through the administrative action?

→ `Tom.clarkson@infinitechsolutions.xyz`

#### **Q22:** Examine the application context of the privilege escalation. What unique identifier was assigned to the application that became associated with the newly privileged user?

→ `9999-8888`

### Persistence Enhancement & Data Exfiltration

#### **Q23:** After obtaining elevated privileges, attackers attempted to modify existing persistence mechanisms. What specific Azure resource type was targeted for updates within the automation account?

![image.png](image%2017.png)

![image.png](image%2018.png)

→ `runbook`

#### **Q24:** Trace the source of the persistence modification activities. From which IP address were the automation account updates initiated?

→ `35.158.160.255`

#### **Q25:** Investigate the data exfiltration phase of the attack. Which Azure Key Vaults were accessed during the secret extraction activities?

```json
AzureDiagnostics_CL 
| where ResourceType contains "vault"
| where CallerIPAddress == "35.158.160.255"
```

![image.png](image%2019.png)

→ `CORP-KV-PROD, FINANCE-KV-EU, INFRA-BACKUP-KV`

## **Tổng quan timeline**

| Thời gian (UTC) | Giai đoạn | Hoạt động của attacker | Bằng chứng |
| --- | --- | --- | --- |
| Trước 19:10:24 – 01/07/2025 | Initial Reconnaissance | Dò tìm và thử đăng nhập trên các máy Windows. | `ITWS01` có nhiều lần đăng nhập thất bại nhất (17 lần). |
| 01/07/2025 – 19:10:24 | Machine Compromise | Cài đặt Windows Service độc hại trên `ITWS01`. | Service `c316a11`, file `c316a11.exe`, chạy dưới `LocalSystem`; tài khoản cài đặt `ITWS01\infinitetechadmin`. |
| Sau 19:10:24 | Password Spraying | Thực hiện Password Spraying vào Microsoft Entra ID. | 63 lần đăng nhập thất bại với mã `50126`; 52 IP duy nhất tham gia. |
| Sau 19:10:24 | Account Lockout | Tiếp tục thử xác thực trên nhiều tài khoản. | `Sarah Miles` và `Alice Jones` bị khóa tài khoản. |
| **01/07/2025 – 19:21:19** | Initial Cloud Compromise | Đăng nhập thành công vào tài khoản Maya Wilson. | `maya.wilson@infinitechsolutions.xyz`; User-Agent Edge 138 trên Windows. |
| **01/07/2025 – 19:25:20** | Authentication Persistence | Xuất hiện non-interactive authentication từ tài khoản Maya Wilson. | Cách lần đăng nhập thành công đầu tiên khoảng 4 phút. |
| Sau 19:25:20 | Additional Account Access | Phát hiện hoạt động non-interactive authentication đáng ngờ từ Tom Clarkson. | `Tom.clarkson@infinitechsolutions.xyz`, có IP và User-Agent tương đồng. |
| Trong giai đoạn hậu xâm nhập | Graph API Reconnaissance | Truy vấn Microsoft Graph để liệt kê người dùng. | IP `48.211.64.27`; endpoint `/beta/users/microsoft.graph.delta()`. |
| Trong giai đoạn hậu xâm nhập | Organization Reconnaissance | Thu thập thông tin Microsoft Entra tenant. | IP `51.11.96.191`; endpoint `/v1.0/organization/{organizationId}`. |
| Trong giai đoạn hậu xâm nhập | Automated Persistence | Chiếm dụng Azure Automation Account và thiết lập cơ chế thực thi định kỳ. | Account `DAILYCHECKER`; Runbook `UsersReminders`; Schedule `DailyUsersReminder`. |
| Vài giờ sau initial compromise | Privilege Escalation | Thực hiện thao tác thêm Owner cho ứng dụng. | `Add owner to application`; ứng dụng `InfinivaultApp`; đối tượng được thêm là `Tom.clarkson@infinitechsolutions.xyz`; ID `9999-8888`. |
| Giai đoạn sau privilege escalation | Persistence Enhancement | Cập nhật thành phần persistence trong Azure Automation. | Resource Type `runbook`; IP nguồn `35.158.160.255`. |
| Giai đoạn cuối | Data Access / Potential Exfiltration | Truy cập các Azure Key Vault từ IP đáng ngờ. | `CORP-KV-PROD`, `FINANCE-KV-EU`, `INFRA-BACKUP-KV`. |

### **Kết luận**

Chuỗi tấn công bắt đầu từ hoạt động dò tìm và xác thực trên hệ thống Windows, tập trung vào máy `ITWS01`. Sau khi xâm nhập và cài đặt service độc hại, attacker triển khai Password Spraying trên Microsoft Entra ID, chiếm được tài khoản `Maya Wilson` và tiếp tục duy trì truy cập thông qua non-interactive authentication.

Tiếp theo, attacker khai thác các quyền Microsoft Graph để thu thập thông tin người dùng và tổ chức, đồng thời sử dụng Azure Automation với Runbook và Schedule để thiết lập persistence. Hoạt động được mở rộng bằng cách thêm `Tom Clarkson` làm Owner của `InfinivaultApp`, sau đó cập nhật Runbook và truy cập các Azure Key Vault chứa dữ liệu nhạy cảm.