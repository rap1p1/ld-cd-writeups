# Code Blue - APT29

## Scenario

On February 10, 2026, the Security Operations Center (SOC) at Meridian Health, a mid-sized healthcare organization managing outpatient clinics, diagnostic centers, and a small research division, received multiple security alerts indicating suspicious authentication activity.

Meridian Health recently modernized their IT infrastructure, migrating critical workloads to Microsoft Azure and adopting cloud-based collaboration tools including Microsoft 365 and Miro for their clinical research teams. As part of their digital transformation, they implemented federated authentication using SAML for single sign-on across their SaaS applications.

The incident began when the SOC detected multiple failed authentication attempts against a user account, followed by a successful login from an unfamiliar external IP address. Shortly after, suspicious OAuth consent activity and unauthorized access patterns were detected across Azure resources, Key Vault, and third-party applications.

Initial triage suggests the attacker leveraged the initial compromise to pivot through multiple accounts, access sensitive secrets, and potentially exfiltrate protected health information (PHI). The attack pattern indicates sophisticated techniques consistent with advanced persistent threat (APT) activity.

Your task is to investigate the full scope of this breach using Microsoft Sentinel. The available logs for this investigation include: SignInLogs, AuditLogs, KeyVaultLogs, AzureActivity, StorageBlobLogs, MiroAuditLogs, and OfficeActivity, trace the attacker's movements across Azure and connected applications, identify all compromised accounts, and document the techniques used throughout the attack chain.

## Questions

### Initial Access

#### **Q1:** The attack begins with a password spray targeting Taylor. As the authentication attempts progressed, different error codes were returned. What were the observed error codes, in chronological order?

```json
SignInLogs_CL 
| where User contains "taylor"
| where Status contains "fail"
| summarize count() by User, SignInErrorCode, IPaddress
```

![image.png](image.png)

| Result Code | Tên lỗi | Ý nghĩa |
| --- | --- | --- |
| **50126** | InvalidUserNameOrPassword | Username hoặc password không chính xác. |
| **50076** | UserStrongAuthClientAuthNRequired | Microsoft yêu cầu MFA do Conditional Access, thay đổi cấu hình hoặc đăng nhập từ vị trí mới. |
| **50078** | UserStrongAuthExpired | MFA đã hết hiệu lực theo chính sách; người dùng phải thực hiện lại MFA. |
| **50173** | FreshTokenNeeded | Grant/token hiện tại đã bị thu hồi hoặc hết hiệu lực; cần xác thực và lấy token mới. |

→ `50126, 50076` từ 2 địa chỉ IP ngoại: `193.36.119.162` và `72.43.131.24`

#### **Q2:** The password spray eventually found the correct password, but the attacker couldn't complete authentication due to MFA. The attacker then proceeded with a phishing attack. Attackers often use typosquatting to create convincing phishing domains that closely resemble legitimate ones. What is the sender domain used in the phishing email?

```json
OfficeActivity_CL 
| where Operations contains "mail"
| where UserIds == "taylor.martinez@meridianhealth.org"
```

Parse các giá trị trong AuditData:

```json
OfficeActivity_CL 
| where Operations contains "mail"
| where UserIds == "taylor.martinez@meridianhealth.org"
| extend AD = parse_json(AuditData)
| project
    CreationTime = todatetime(AD.CreationTime),
    User = tostring(AD.UserId),
    IPAddress = tostring(AD.ClientIP),
    ResultStatus = tostring(AD.ResultStatus),
    Workload = tostring(AD.Workload),
    MailAccessType = tostring(AD.MailAccessType),
    Subject = tostring(AD.Item.Subject),
    ItemId = tostring(AD.Item.Id),
    InternetMessageId = tostring(AD.Item.InternetMessageId),
    FolderPath = tostring(AD.Item.ParentFolder.Path)
```

Có một vấn đề là logs của SigninLogs_CL không chứa thời gian đăng nhập nên điều tra sẽ hơi mất thời gian.

Quanh quẩn câu hỏi này xung quanh Operations chứa “Mail”, hóa ra lại là ngõ cụt, hướng điều tra đúng là tập trung vào `MessageReceived` 

![image.png](image%201.png)

```json
OfficeActivity_CL
| summarize count() by Operations

OfficeActivity_CL
| where Operations contains "Receive"
| where UserIds == "taylor.martinez@meridianhealth.org"

```

![image.png](image%202.png)

```json
{""CreationTime"": ""2026-02-10T10:52:00"", ""Id"": ""076145f7-f789-4904-a7ad-ed1755c25ca2"", ""Operation"": ""MessageReceived"", ""OrganizationId"": ""a7b2c91d-8d4e-4f23-b156-9e8c7a6d5f42"", ""RecordType"": 2, ""ResultStatus"": ""Succeeded"", ""Workload"": ""Exchange"", ""UserId"": ""taylor.martinez@meridianhealth.org"", ""ExternalAccess"": true, ""ClientIP"": ""193.36.119.162"", ""SenderAddress"": ""support@rnicrosoft.com"", ""SenderOrganization"": ""rnicrosoft.onmicrosoft.com"", ""RecipientAddress"": ""taylor.martinez@meridianhealth.org"", ""Item"": {""From"": ""support@rnicrosoft.com"", ""Subject"": ""Action required: Verify your Microsoft 365 subscription"", ""Id"": ""AAMkAGef5dced2b29842929439"", ""InternetMessageId"": ""<fb49fb5b-15cc-4cd5-aef1-41efe4d7319a@rnicrosoft.onmicrosoft.com>"", ""ParentFolder"": {""Path"": ""\\Inbox""}, ""SizeInBytes"": 15234}, ""MailboxOwnerUPN"": ""taylor.martinez@meridianhealth.org"", ""OrganizationName"": ""meridianhealth.onmicrosoft.com""}
```

`taylor.martinez@meridianhealth.org` nhận được một email từ `support@rnicrosoft.com` với subject `Action required: Verify your Microsoft 365 subscription` vào `2026-02-10T10:52:00` 

Domain `rnicrosoft.com` được dùng để giả mạo domain của Microsoft.

#### **Q3:** Threat intelligence often relies on geographic attribution. What is the country associated with the attacker's first IP address, according to the logs?

![image.png](image%203.png)

`193.36.119.162` được ghi lại bắt nguồn từ `Russia`

#### **Q4:** What is the name of the phishing technique the attacker used to bypass MFA and gain access?

→ `Device Code Phishing`

#### **Q5:** This phishing technique is particularly dangerous because it uses legitimate Microsoft login pages. However, it has a built-in time limitation. What is the default lifetime (in minutes) before the authentication code expires?

→ `15`

#### **Q6:** What Entra ID Conditional Access policy setting can block this type of authentication flow?

![image.png](image%204.png)

→ `device code flow`

### Post-Compromise: Token Abuse & Initial Discovery

#### **Q7:** After the initial compromise, the attacker abused OAuth token families (FOCI) to access multiple applications without re-authentication. Excluding the initial phishing application, how many additional applications did the attacker access using this method?

```json
AuditLogs_CL 
| where ActorUserPrincipalName contains "taylor.martinez"
```

![image.png](image%205.png)

→ `4`

#### **Q8:** What is the CorrelationId of the first directory enumeration activity performed by the attacker?

![image.png](image%206.png)

```json
[{"Key": "ApplicationName", "Value": "Graph Explorer"}]
```

→ `e60ef323-cc98-3fb1-a8da-fb7097909857`

### Mailbox Exploitation & Credential Discovery

#### **Q9:** The attacker configured email forwarding on the compromised mailbox for persistent access. To what external email address were the emails forwarded?

![image.png](image%207.png)

```json
[{"Key": "ExternalForwarding", "Value": "Enabled"}, {"Key": "ForwardingAddress", "Value": "t.martinez.backup@protonmail.com"}]
```

→ `t.martinez.backup@protonmail.com`

#### **Q10:** What is the name of the malicious inbox rule created by the attacker to hide security alerts and notifications?

→ `IT Updates`

#### **Q11:** During the initial reconnaissance within the user's account, how many emails were accessed and how many files were downloaded?

![image.png](image%208.png)

```json
OfficeActivity_CL
| where UserIds contains "taylor.mar"
| where Operations contains "MailItemsAccessed"
| where CreationDate > (datetime(2026-02-10T11:06:30.789Z))
```

![image.png](image%209.png)

Thời gian attacker truy cập vào thành công là `2026-02-10T11:06:30.789Z`

![image.png](image%2010.png)

![image.png](image%2011.png)

→ `64, 98`

#### **Q12:** While searching through the victim's emails and files, the attacker discovered an Excel file containing credentials for a service account. What is the UPN of this first compromised service account?

![Screenshot 2027-01-01 195510.png](Screenshot_2027-01-01_195510.png)

```json
{"CreationTime": "2026-02-10T11:27:00", "Id": "ae1f3bc5-b65f-4a9e-81b0-37eafdf7d3c6", "Operation": "FileDownloaded", "OrganizationId": "a7b2c91d-8d4e-4f23-b156-9e8c7a6d5f42", "RecordType": 6, "ResultStatus": "Succeeded", "Workload": "OneDrive", "ClientIP": "193.36.119.162", "UserId": "taylor.martinez@meridianhealth.org", "SourceFileName": "svc-automation_Credentials_Backup.xlsx", "SourceRelativeUrl": "personal/taylor_martinez_meridianhealth_org/Documents/svc-automation_Credentials_Backup.xlsx", "ObjectId": "https://meridianhealth-my.sharepoint.com/personal/taylor_martinez_meridianhealth_org/Documents/svc-automation_Credentials_Backup.xlsx", "ItemType": "File", "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "SiteUrl": "https://meridianhealth-my.sharepoint.com/personal/taylor_martinez_meridianhealth_org"}

```

Tài khoản bị compromised ghi lại đã tải `svc-automation_Credentials_Backup.xlsx` qua `https://meridianhealth-my.sharepoint.com/personal/taylor_martinez_meridianhealth_org/Documents/svc-automation_Credentials_Backup.xlsx` 

```json
SignInLogs_CL
| where Username contains "svc-automation"
```

![image.png](image%2012.png)

2 IP ngoại đăng nhập vào là `141.255.164.11`, `91.132.139.195`

→ `svc-automation@meridianhealth.org`

### Privilege Escalation & Lateral Movement

#### **Q13** After noticing suspicious activity, the victim attempted to secure their account. At what time (ActivityDateTime) did the victim change their password?

![image.png](image%2013.png)

→ `2026-02-10 11:48`

#### **Q14** The attacker switched infrastructure when pivoting to the first compromised service account. What IP address was used to authenticate as this service account?

→ `91.132.139.195`

#### **Q15** Using the first compromised service account, the attacker enumerated Azure Automation resources. What are the names of the Automation Accounts discovered?

![image.png](image%2014.png)

→ `aa-meridian-prod, meridian-automation`

#### **Q16** The attacker examined job outputs from one of the Automation Accounts and discovered credentials for another service account. What is the password that was exposed in the job output?

```json
{"statusCode": "OK", "jobOutput": "Deployment started...\nConnecting to Azure...\nUsing service account: svc-deploy@meridianhealth.org\nCredential: D3pl0y#Pr0d!2026\nDeployment completed successfully."}
```

→ `D3pl0y#Pr0d!2026`

#### **Q17** The attacker continued enumerating Azure resources and found credentials for a third service account in the deployment history. What is the UPN of this third compromised service account?

Pivot điều tra từ CallerIP tìm được ở câu trước:

```json
AzureActivity_CL
| where CallerIPAddress == "91.132.139.195"
| where Properties contains "svc"
```

![image.png](image%2015.png)

```json
{"statusCode": "OK", "template": {"parameters": {"federationServiceAccount": "svc-federation@meridianhealth.org", "federationPassword": "F3d3r@t!0n#Secure2026", "keyVaultName": "kv-meridian-prod"}}}
```

→ `svc-federation@meridianhealth.org`

### High-Value Asset Discovery

#### **Q18** The attacker discovered that the third service account has Key Vault access permissions and proceeded to access it. What is the name of the Key Vault that was successfully accessed?

```json
KeyVaultLogs_CL
| where Identity_ClaimUpn contains "svc-federation@meridianhealth.org"
```

![image.png](image%2016.png)

![image.png](image%2017.png)

→ `KV-MERIDIAN-PROD-9474`

#### **Q19** The attacker extracted multiple secrets from the Key Vault. What is the name of the secret containing the SAML signing certificate?

→ `miro-saml-certificate`

#### **Q20** Among the secrets stored in the Key Vault, what is the name of the secret that contains the password for the fourth service account credentials?

→ `svc-backup-password`

### Federation Compromise

#### **Q21** With the SAML signing certificate and its password, the attacker can forge authentication tokens to impersonate any user. What are the usernames (without domain) of the two users impersonated via Silver SAML? (Format: user1, user2)

```json
MiroAuditLogs_CL
| where ipaddress == "91.132.139.195"
```

![image.png](image%2018.png)

→ `dr.sara.chen, james.wilson` 

#### **Q22** At what time (UTC) did the first Silver SAML impersonation login occur?

![image.png](image%2019.png)

→ `2026-02-10 12:18`

#### **Q23** Identity federation abuse is a common post-compromise technique used to bypass authentication controls. What is the MITRE ATT&CK technique ID for forging SAML tokens?

![image.png](image%2020.png)

→ `T1606.002`

### Data Exfiltration: Collaboration Platform

#### **Q24:** During the Miro exfiltration phase, a third IP address is observed in the activity logs. What is the associated User-Agent string for that IP address?

```json
MiroAuditLogs_CL
| where timestamp > datetime(2026-02-10T12:18:34.567Z)
| where useremail contains "james.wilson" or useremail contains "dr.sara.chen"
| distinct ipaddress
```

![image.png](image%2021.png)

Xuất hiện thêm IP thứ 3: **`193.36.116.119`** 

![image.png](image%2022.png)

→ `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0`

#### **Q25:** How many unique Miro boards were exported in total?

```json
MiroAuditLogs_CL
| where timestamp > datetime(2026-02-10T12:18:34.567Z)
| where useremail contains "james.wilson" or useremail contains "dr.sara.chen"
| where eventtype contains "export"
| distinct boardname
```

![image.png](image%2023.png)

→ `15`

### Data Exfiltration: Cloud & Hybrid Infrastructure

#### **Q26** During the Azure enumeration phase, the attacker identified an SQL server and enumerated its databases. What are the names of the discovered databases?

```json
AzureActivity_CL 
| where OperationName contains "sql"
| where EventInitiatedBy contains "svc"
```

![image.png](image%2024.png)

→ `PatientDB, AnalyticsDB, AuditDB`

#### **Q27** The attacker enumerated Azure Arc hybrid machines. What are the names of all Arc machines discovered? (comma-separated)

```json
AzureActivity_CL 
| where OperationName contains "machine"
| where EventInitiatedBy contains "svc-auto" or EventInitiatedBy contains "svc-deploy"
```

![image.png](image%2025.png)

→ `arc-dc01, arc-database01, arc-storage01`

#### **Q28** The attacker switched to a fourth IP address for additional operations. What is this IP address?

![image.png](image%2026.png)

→ `141.255.164.11`

#### **Q29** What is the name of the storage account targeted for data exfiltration?

```json
AzureActivity_CL
| where CallerIPAddress == "141.255.164.11"
```

![image.png](image%2027.png)

![image.png](image%2028.png)

Attacker đã truy cập vào blob để đọc các containers.

```json
StorageBlobLogs_CL 
| where CallerIpAddress == "141.255.164.11"
```

![image.png](image%2029.png)

Bên trong StorageAccunt `stpatientdata9474` chứa nhiều containers chứa nhiều objects với các tên khả nghi như export, config, …

```json
AuditLogs_CL 
| where IPAddress == "141.255.164.11" 
```

![image.png](image%2030.png)

```json
[{"Key": "Scope", "Value": "/subscriptions/18869eec-da65-45c4-aaaa-fe21203f47ae/resourceGroups/RG-Healthcare/providers/Microsoft.Storage/storageAccounts/stpatientdata9474"}]
```

→ `stpatientdata9474`

#### **Q30** What are the names of all containers accessed by the attacker, ordered from highest to lowest based on the number of logged operations?

```json
StorageBlobLogs_CL 
| where CallerIpAddress == "141.255.164.11"
| where OperationName contains "get"
| summarize count() by ContainerName
```

![image.png](image%2031.png)

→ `patient-records, phi-data, backups, audit-logs`

#### **Q31** During the exfiltration phase, the attacker generated a SAS token. What is the expiration date and what permissions were granted on this token? (Format: YYYY-MM-DD, permissions)

![image.png](image%2032.png)

→ `2026-02-17, rl`

#### **Q32** User Delegation SAS tokens allow delegated access to Azure Blob Storage resources without sharing account keys. These tokens are time-limited to reduce risk of misuse. What is the maximum validity period (in days) for a User Delegation SAS token?

![image.png](image%2033.png)

→ `7 days`

### Persistence: Application Backdoors

#### **Q33** The attacker established persistence by adding backdoor credentials and escalating privileges on multiple OAuth applications. What are the display names of the applications modified, in chronological order? (Format: app1, app2, app3, app4)

```json
AuditLogs_CL 
| where Activity contains "add"
| where ActorUserPrincipalName contains "svc"
```

![image.png](image%2034.png)

```json
[{"Key": "AppId", "Value": "c03fc1fd-6f0a-43d7-9735-ecadb63f510a"}, {"Key": "ServicePrincipalName", "Value": "MobileHealthApp"}, {"Key": "KeyDescription", "Value": "Legacy API Access Key"}, {"Key": "KeyType", "Value": "Password"}, {"Key": "KeyUsage", "Value": "Sign"}, {"Key": "EndDate", "Value": "2027-02-10T00:00:00Z"}]
AuditLogs_CL
Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.14393.7155
[{"Key": "AppId", "Value": "b495d139-1657-49e6-8f62-1c428a38694e"}, {"Key": "ServicePrincipalName", "Value": "PatientPortalApp"}, {"Key": "KeyDescription", "Value": "Legacy API Access Key"}, {"Key": "KeyType", "Value": "Password"}, {"Key": "KeyUsage", "Value": "Sign"}, {"Key": "EndDate", "Value": "2027-02-10T00:00:00Z"}]
AuditLogs_CL
Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.14393.7155
[{"Key": "AppId", "Value": "dd0e1806-6de2-47bf-9f9d-05f4114195b1"}, {"Key": "ServicePrincipalName", "Value": "MeridianIntegrationApp"}, {"Key": "KeyDescription", "Value": "Legacy API Access Key"}, {"Key": "KeyType", "Value": "Password"}, {"Key": "KeyUsage", "Value": "Sign"}, {"Key": "EndDate", "Value": "2027-02-10T00:00:00Z"}]
AuditLogs_CL
Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.14393.7155
[{"Key": "AppId", "Value": "c03fc1fd-6f0a-43d7-9735-ecadb63f510a"}, {"Key": "ServicePrincipalName", "Value": "MobileHealthApp"}, {"Key": "KeyDescription", "Value": "Mobile Sync Key"}]
AuditLogs_CL
Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.14393.7155
[{"Key": "AppId", "Value": "b495d139-1657-49e6-8f62-1c428a38694e"}, {"Key": "ServicePrincipalName", "Value": "PatientPortalApp"}, {"Key": "KeyDescription", "Value": "Legacy API Key"}]
```

→ `Miro, MobileHealthApp, PatientPortalApp, MeridianIntegrationApp`

#### **Q34** After adding backdoor credentials to multiple applications, the attacker discovered that one of them had existing permissions for Microsoft 365 data and used it to access sensitive data. How many MailItemsAccessed and FileDownloaded events were logged through this backdoor application? (Format: emails, files)

```json
AuditLogs_CL
| where IPAddress in ("141.255.164.11","91.132.139.195", "193.36.116.119", "193.36.119.162")
| distinct ActorUserPrincipalName
```

Thông qua query này ta đã biết được có 4 tài khoản bị compromised: 

- taylor.martinez@meridianhealth.org
- svc-automation@meridianhealth.org
- svc-deploy@meridianhealth.org
- svc-federation@meridianhealth.org

![image.png](image%2035.png)

Ta sẽ pivot theo `AppAccessContext` trong AuditData để tìm câu trả lời:

```json
OfficeActivity_CL
| where Operations == "MailItemsAccessed"
| where AuditData has_any ("Miro" ," MobileHealthApp", "PatientPortalApp", "MeridianIntegrationApp")
```

![image.png](image%2036.png)

```json
OfficeActivity_CL
| where Operations == "FileDownloaded"
| where AuditData has_any ("Miro" ," MobileHealthApp", "PatientPortalApp", "MeridianIntegrationApp")
| where AuditData has_any ("141.255.164.11","91.132.139.195", "193.36.116.119", "193.36.119.162")
```

![image.png](image%2037.png)

Loại trừ 1 event trước giai đoạn exfiltration, tìm được đáp án còn lại.

→ `116, 165`

### Threat Intelligence & Remediation

#### **Q35** Understanding MITRE ATT&CK techniques helps map attacker behaviors. Which MITRE ATT&CK technique ID corresponds to abusing OAuth tokens or the device code flow to access applications without needing user credentials?

![image.png](image%2038.png)

→ `T1528`

#### **Q36** Email rules abuse is a common method attackers use to maintain persistence and evade detection. What is the MITRE ATT&CK technique ID for creating Email Forwarding Rules?

![image.png](image%2039.png)

→  ****`T1114.003`

#### **Q37** OAuth application compromise can allow attackers to access sensitive data without user credentials. Which MITRE ATT&CK technique ID corresponds to adding credentials to OAuth applications?

![image.png](image%2040.png)

→ `T1098.001`

#### **Q38** What Azure Key Vault diagnostic setting category must be enabled to log all secret access attempts?

![image.png](image%2041.png)

![image.png](image%2042.png)

→ `auditevent`

#### **Q39** Instead of storing credentials in Automation runbooks or deployment templates, what Azure feature should be used to eliminate the need for stored secrets?

![image.png](image%2043.png)

→ `Managed Identity`

## **Tổng quan Timeline**

| Thời gian (UTC) | Giai đoạn | Hoạt động của attacker | Kết quả / dấu vết |
| --- | --- | --- | --- |
| Trước 10:52 | Initial Access | Password Spray nhắm vào Taylor Martinez | IP `193.36.119.162`, `72.43.131.24`; lỗi `50126`, `50076` |
| 10:52 | Phishing | Gửi email giả mạo Microsoft đến Taylor | `support@rnicrosoft.com`; chủ đề Verify your Microsoft 365 subscription |
| Sau phishing | MFA Bypass | Sử dụng Device Code Phishing | Device Code có thời hạn mặc định 15 phút |
| 11:06:30 | Account Compromise | Attacker hoàn tất truy cập tài khoản Taylor | Bắt đầu mốc điều tra hoạt động sau compromise |
| Sau 11:06:30 | Mailbox Exploitation | Truy cập mailbox và OneDrive; thiết lập email forwarding và inbox rule | 64 email được truy cập, 98 file được download; forwarding đến `t.martinez.backup@protonmail.com`; rule `IT Updates` |
| 11:27 | Credential Discovery | Download file chứa credentials service account | `svc-automation_Credentials_Backup.xlsx`; tài khoản `svc-automation@meridianhealth.org` |
| 11:48 | Victim Response | Taylor thay đổi mật khẩu | Attacker đã chuyển hướng sang khai thác service account |
|  | Lateral Movement | Đăng nhập bằng `svc-automation` và khám phá Azure Automation | IP `91.132.139.195`; tìm thấy `aa-meridian-prod`, `meridian-automation` |
|  | Credential Discovery | Khám phá credentials service account thứ hai trong Automation job output | `svc-deploy@meridianhealth.org` |
|  | Credential Discovery | Tìm credentials service account thứ ba trong deployment history | `svc-federation@meridianhealth.org` |
|  | Key Vault Access | Truy cập Key Vault và trích xuất secrets | `KV-MERIDIAN-PROD-9474`; lấy `miro-saml-certificate`, `svc-backup-password` |
| 12:18 | Federation Compromise | Thực hiện Silver SAML impersonation | Giả mạo `dr.sara.chen` và `james.wilson`; MITRE `T1606.002` |
| Sau 12:18 | Miro Exfiltration | Truy cập và export dữ liệu trên Miro | IP `193.36.116.119`; export 15 boards |
|  | Azure Enumeration | Khám phá SQL databases và Azure Arc machines | `PatientDB`, `AnalyticsDB`, `AuditDB`; `arc-dc01`, `arc-database01`, `arc-storage01` |
|  | Storage Discovery | Chuyển sang IP `141.255.164.11`, tìm kiếm Storage Account | `stpatientdata9474` |
|  | Cloud Exfiltration | Truy cập các Blob containers và tạo SAS token | `patient-records`, `phi-data`, `backups`, `audit-logs`; SAS hết hạn `2026-02-17`, quyền `rl` |
|  | Data Access | Đọc dữ liệu nhạy cảm trong Blob Storage | `phi-data/patient_ssn_dob_export.csv`; `GetBlob`, HTTP `200` |
| Chưa xác định | Persistence | Thêm credentials vào các OAuth applications | `Miro` → `MobileHealthApp` → `PatientPortalApp` → `MeridianIntegrationApp` |
| Giai đoạn sau exfiltration | Microsoft 365 Exfiltration | Sử dụng backdoor `MeridianIntegrationApp` để truy cập Microsoft 365 | 116 `MailItemsAccessed`, 165 `FileDownloaded` |

### **Tổng hợp các tài khoản bị compromise**

| Tài khoản | Vai trò trong chuỗi tấn công |
| --- | --- |
| `taylor.martinez@meridianhealth.org` | Tài khoản bị chiếm đầu tiên |
| `svc-automation@meridianhealth.org` | Service account đầu tiên, dùng để khám phá Azure Automation |
| `svc-deploy@meridianhealth.org` | Service account thứ hai, credentials lấy từ job output |
| `svc-federation@meridianhealth.org` | Service account thứ ba, có quyền truy cập Key Vault |

### **Các IP quan trọng**

| IP Address | Vai trò |
| --- | --- |
| `193.36.119.162` | Password Spray, phishing và truy cập ban đầu |
| `72.43.131.24` | Password Spray / authentication activity |
| `91.132.139.195` | Pivot sang service account và Silver SAML |
| `193.36.116.119` | Miro exfiltration |
| `141.255.164.11` | Azure enumeration và Storage Blob access |

### **Remediation**

| Vấn đề phát hiện | Biện pháp khắc phục |
| --- | --- |
| Device Code Phishing | Conditional Access chặn Device Code Flow |
| OAuth token abuse | Kiểm soát OAuth consent, thu hồi token và rà soát quyền ứng dụng |
| Email forwarding / Inbox rule | Audit và cảnh báo khi có forwarding ra ngoài hoặc rule bất thường |
| Credentials lưu trong Automation | Sử dụng Managed Identity thay vì lưu secrets trong Runbooks |
| Secrets trong Key Vault | Bật diagnostic category `AuditEvent` |
| Silver SAML | Bảo vệ SAML signing certificate, giám sát thay đổi federation |
| OAuth application backdoor | Giám sát việc thêm credentials và thay đổi API permissions |

### **Kết luận**

Sự cố tại Meridian Health là một chuỗi tấn công có chủ đích, trong đó attacker không chỉ dừng lại ở việc chiếm quyền truy cập một tài khoản người dùng mà còn từng bước mở rộng quyền kiểm soát sang các service account, tài nguyên Azure, hệ thống xác thực liên kết và những ứng dụng SaaS của tổ chức. Điểm khởi đầu của cuộc tấn công là tài khoản `taylor.martinez@meridianhealth.org`, bị nhắm mục tiêu thông qua Password Spray. Khi gặp trở ngại với cơ chế MFA, attacker chuyển sang sử dụng phishing thông qua domain giả mạo `rnicrosoft.com`, kết hợp Device Code Phishing để lợi dụng quy trình xác thực hợp pháp của Microsoft. Sau khi có được quyền truy cập, attacker tiếp tục lạm dụng OAuth token và FOCI để truy cập các ứng dụng khác mà không cần thực hiện lại quá trình xác thực, qua đó mở rộng phạm vi hoạt động trong môi trường Microsoft 365.

Sau khi chiếm được mailbox của Taylor, attacker tập trung vào việc thu thập thông tin và thiết lập cơ chế duy trì quyền truy cập. Các hoạt động được ghi nhận bao gồm cấu hình email forwarding đến địa chỉ bên ngoài, tạo inbox rule `IT Updates` nhằm che giấu các thông báo bảo mật, truy cập email và download dữ liệu từ OneDrive. Đáng chú ý, attacker đã phát hiện file `svc-automation_Credentials_Backup.xlsx` chứa thông tin đăng nhập của service account `svc-automation@meridianhealth.org`. Đây là bước chuyển quan trọng từ việc khai thác một tài khoản người dùng sang khai thác các tài khoản có quyền truy cập vào tài nguyên hạ tầng. Bằng cách tiếp tục sử dụng credentials bị lộ trong Azure Automation job outputs và deployment history, attacker lần lượt thu thập được thông tin đăng nhập của `svc-deploy@meridianhealth.org` và `svc-federation@meridianhealth.org`. Điều này cho thấy việc lưu trữ credentials trong các file backup, Automation runbooks, job outputs và deployment templates đã tạo ra nhiều cơ hội để attacker mở rộng quyền truy cập.

Một trong những bước nguy hiểm nhất của cuộc tấn công là việc attacker truy cập thành công Key Vault `KV-MERIDIAN-PROD-9474` thông qua service account `svc-federation@meridianhealth.org`. Tại đây, attacker thu thập được SAML signing certificate `miro-saml-certificate` cùng các secrets khác, từ đó thực hiện Silver SAML để giả mạo danh tính những người dùng có quyền truy cập cao hơn. Hai tài khoản được xác định bị impersonate là `dr.sara.chen` và `james.wilson`, với lần đăng nhập Silver SAML đầu tiên được ghi nhận vào khoảng 12:18 UTC ngày 10/02/2026. Việc kiểm soát được SAML signing certificate có ý nghĩa đặc biệt nghiêm trọng vì attacker có thể tạo các authentication token giả mạo mà hệ thống nhận dạng liên kết có thể tin tưởng, qua đó vượt qua những cơ chế xác thực thông thường và tiếp cận các ứng dụng khác bằng danh tính của người dùng hợp lệ.

Sau khi chiếm quyền truy cập các tài khoản có giá trị, attacker mở rộng hoạt động thu thập dữ liệu sang cả nền tảng collaboration và hạ tầng cloud. Trên Miro, attacker đã export tổng cộng 15 boards thông qua các tài khoản bị impersonate. Đối với môi trường Azure, attacker thực hiện reconnaissance trên SQL Server, Azure Arc và Storage Account để xác định những tài nguyên có khả năng chứa dữ liệu quan trọng. Đáng chú ý, Storage Account `stpatientdata9474` đã bị truy cập từ IP `141.255.164.11`; attacker tiếp cận nhiều container, bao gồm `patient-records`, `phi-data`, `backups` và `audit-logs`, đồng thời tạo SAS token với quyền đọc và liệt kê (`rl`). Log `StorageBlobLogs` còn ghi nhận hoạt động `GetBlob` thành công đối với file `patient_ssn_dob_export.csv` trong container `phi-data`, với HTTP status code `200`.

Bên cạnh việc thu thập dữ liệu, attacker còn thiết lập cơ chế persistence thông qua việc thêm credentials vào nhiều OAuth applications, bao gồm `Miro`, `MobileHealthApp`, `PatientPortalApp` và `MeridianIntegrationApp`. Đặc biệt, `MeridianIntegrationApp` được phát hiện có sẵn quyền truy cập dữ liệu Microsoft 365. Attacker đã lợi dụng ứng dụng này để tiếp tục truy cập mailbox và download file, với tổng cộng 116 sự kiện `MailItemsAccessed` và 165 sự kiện `FileDownloaded` được ghi nhận. Điều này cho thấy ngay cả khi quyền truy cập của tài khoản người dùng ban đầu bị ảnh hưởng hoặc thay đổi, các credentials được cài vào ứng dụng vẫn có thể trở thành một con đường truy cập độc lập, giúp attacker tiếp tục duy trì hoạt động trong môi trường của tổ chức.

Từ những bằng chứng thu thập được, có thể xác định nguyên nhân cốt lõi của sự cố không chỉ nằm ở việc một người dùng bị lừa đảo mà còn liên quan đến nhiều điểm yếu trong quá trình quản lý danh tính, credentials và quyền truy cập cloud. Cụ thể, việc thiếu kiểm soát đối với Device Code Flow, quản lý OAuth permissions chưa chặt chẽ, lưu trữ credentials trong các tài nguyên Automation, bảo vệ SAML signing certificate chưa đầy đủ và không kiểm soát tốt việc thêm credentials vào OAuth applications đã tạo điều kiện cho attacker mở rộng quyền kiểm soát từ một tài khoản ban đầu sang nhiều hệ thống khác nhau. Vì vậy, các biện pháp khắc phục cần tập trung vào việc tăng cường Conditional Access, rà soát và thu hồi các OAuth tokens đáng ngờ, kiểm soát OAuth consent và application permissions, bảo vệ Key Vault, thay thế credentials lưu trữ bằng Managed Identity, đồng thời giám sát những thay đổi bất thường đối với Service Principal, Application Credentials và các quy tắc email.