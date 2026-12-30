# ConsentStorm

## Scenario

On January 21, 2026, the Security Operations Center (SOC) at NexGen Energy received alerts indicating suspicious activity within their Microsoft Entra ID and Azure environment.

The incident appears to have started when an employee in the Finance department received what looked like a legitimate email from a colleague. After interacting with the email, unusual OAuth consent activity and unauthorized access patterns were detected across multiple accounts and Azure resources.

Initial triage suggests the attacker gained access to sensitive cloud resources, pivoted through multiple accounts, and potentially accessed confidential financial data. Threat intelligence indicates the TTPs may be associated with a known APT group.

Your task is to investigate the full scope of this breach, trace the attacker's movements, and document the techniques used throughout the attack chain.

## Questions

### Initial Access

#### **Q1:** What is the email address of the attacker in the initial phishing email?

```jsx
AuditLogs_CL 
| where ActivityDisplayName contains "mail"
| take 10
```

![image.png](image.png)

Ta sẽ điều tra trong bảng `AuditLogs_CL` với Activity Email sent và tách nội dung email trong `TargetResources`

```jsx
AuditLogs_CL 
| where ActivityDisplayName contains "mail"
| extend EmailSubject = extract_json(
    "$[0].modifiedProperties[0].newValue",
    TargetResources,
    typeof(string)
)
| extend TargetUser = extract_json(
    "$[0].displayName",
    TargetResources,
    typeof(string)
)
| project ActivityDateTime, InitiatedByUser, TargetUser, EmailSubject, InitiatedByIpAddress
| order by ActivityDateTime desc
```

![image.png](image%201.png)

4 email subject này trông rất khả nghi:

![image.png](image%202.png)

Tất cả đều được xuất phát từ IP ngoại `51.89.156.153` lần lượt từ 2 user [`david@nexgenenrgy.com`](mailto:david@nexgenenrgy.com) và [`marcus.reid@nexgenenergy.com`](mailto:marcus.reid@nexgenenergy.com) 

#### **Q2:** What is the display name of the malicious OAuth application that the user granted consent to, and how many permissions were requested?

```jsx
AuditLogs_CL
| where InitiatedByUser in ("marcus.reid@nexgenenergy.com", "david@nexgenenrgy.com")
```

![image.png](image%203.png)

![image.png](image%204.png)

```jsx
{
    "id": "e2f84a6c-7d9b-4c3e-a1f5-6b8d9e0c2a47",
    "displayName": "BudgetPlannerApp",
    "type": "ServicePrincipal",
    "modifiedProperties": [
        {
            "displayName": "Permissions",
            "oldValue": "[]",
            "newValue": "[\"User.Read.All\", \"Files.Read.All\", \"Mail.Read\", \"Notes.Read.All\", \"Files.ReadWrite.All\"]"
        }
    ]
}
```

Để hiểu tại sao log này được xác định là OAuth application consent, ta cần hiểu hai khái niệm: Application, OAuth và Consent.

**1. OAuth Application là gì?**

Trước tiên, OAuth 2.0 là một authorization framework (framework ủy quyền), cho phép một ứng dụng truy cập tài nguyên của người dùng thông qua access token mà không cần biết mật khẩu của người dùng.

Ví dụ, bạn sử dụng một ứng dụng quản lý công việc và ứng dụng này muốn đọc email Outlook của bạn.

Thay vì yêu cầu bạn nhập mật khẩu Outlook vào ứng dụng đó, ứng dụng sẽ yêu cầu quyền truy cập thông qua Microsoft Entra ID.

Một ứng dụng sử dụng cơ chế này được gọi là OAuth-enabled application.

Trong Microsoft Entra ID, ứng dụng có thể được đăng ký thông qua Application Registration.

**2. Consent là gì?**

**Consent = Người dùng hoặc quản trị viên chấp thuận cấp quyền cho ứng dụng.**

Hãy tưởng tượng một ứng dụng tên `BudgetPlannerApp` hiển thị thông báo:

> BudgetPlannerApp would like to:
> 
> - Read your emails.
> - Read your files.
> - Read your profile.
> 
> Accept / Cancel
> 

Khi người dùng nhấn Accept, họ đang thực hiện hành động consent.

Có nghĩa là họ cho phép ứng dụng truy cập những tài nguyên được yêu cầu trong phạm vi quyền đã chấp thuận.

Một flow đơn giản:

![image.png](image%205.png)

**Bằng chứng 1 – ActivityDisplayName**

```
Consent to application
```

Đây là dấu hiệu trực tiếp cho biết sự kiện liên quan đến việc cấp consent cho ứng dụng.

**Bằng chứng 2 – TargetResources.type**

```
"type": "ServicePrincipal"
```

Trong Entra ID, Service Principal là danh tính của ứng dụng trong một tenant cụ thể.

Phân biệt hai khái niệm:

| Object | Vai trò |
| --- | --- |
| Application Object | Bản định nghĩa ứng dụng (Application Registration) |
| Service Principal | Danh tính ứng dụng được tạo trong tenant (Enterprise Application) |

**Bằng chứng 3 – ModifiedProperties**

```
"displayName": "Permissions",
"oldValue": "[]",
"newValue": [...]
```

Điều này thể hiện thuộc tính Permissions thay đổi từ danh sách rỗng sang danh sách gồm 5 permissions.

**Bằng chứng 4 – Result**

```
Result: success
```

Hoạt động được ghi nhận thành công.

Kết hợp bốn yếu tố này, chúng ta có căn cứ xác định đây là một sự kiện cấp consent cho `BudgetPlannerApp`.

#### **Q3:** After gaining initial access, how many phishing emails did the attacker send from the compromised account?

→ `3`

#### **Q4:** What is the name of the malicious document that was uploaded to SharePoint?

[Microsoft SharePoint](https://www.microsoft.com/vi-vn/microsoft-365/sharepoint/collaboration) là nền tảng quản lý tài liệu, xây dựng mạng nội bộ (intranet) và cộng tác trên nền web thuộc hệ sinh thái Microsoft 365, giúp doanh nghiệp lưu trữ, chia sẻ và tổ chức thông tin tập trung.

```jsx
OfficeActivity_CL 
| where OperationName contains "upload"
| where Category contains "Sharepoint"
| where UserId in ("marcus.reid@nexgenenergy.com", "david@nexgenenrgy.com")
```

![image.png](image%206.png)

→  `Immediate_Review.doc` được upload lên SharePoint từ tài khoản bị compromised.

### Discovery

#### **Q5:** The attacker enumerated the compromised user's OneDrive files and discovered a PowerShell script containing credentials. What is the name of this script?

![image.png](image%207.png)

Có 2 file `Provisioning-Script.ps1`  và `cleanup-logs.ps1` đã được attacker truy cập.

#### **Q6:** What is the attacker's first IP address used in this attack?

→ `51.89.156.153`

#### **Q7:** Using the service account credentials discovered in the victim’s OneDrive script, the attacker attempted to enumerate Azure resource groups. How many **unique resource groups** were successfully read?

```jsx
AzureActivity_CL 
| where CallerIpAddress == "51.89.156.153"
| order by EventTimestamp desc 
```

![image.png](image%208.png)

Attacker đã dùng service account `svc-provisioner@nexgenenergy.com` để đọc metadata key vault tên `kv-financecore` , secret là `jessica-turner-cred` 

Để điều tra xem secret nào đã được đọc thì ta chuyển sang table `AzureDiagnostics_CL` :

```jsx
AzureDiagnostics_CL 
| where CallerIpAddress == "51.89.156.153"
```

![image.png](image%209.png)

#### **Q8:** Which resources were blocked by ABAC restrictions?

![image.png](image%2010.png)

![image.png](image%2011.png)

→ `kv-financecore, RG-FinanceCore`

#### **Q9:** The attacker explored the Automation Account to find credentials. What is the name of the Automation Account that was accessed?

```jsx
AzureActivity_CL 
| where CallerIpAddress == "51.89.156.153"
| where OperationName contains "automation"
| project EventTimestamp, Resource, ResourceType, Authorization
| order by EventTimestamp desc 
```

![image.png](image%2012.png)

![image.png](image%2013.png)

→ `AutomateOps`

### Credential Access

#### **Q10:** What is the name of the second service account that the attacker compromised using the credentials discovered in the runbook?

```jsx
SigninLogs_CL
| where UserPrincipalName startswith "svc-"
| where IPAddress == "51.89.156.153"
| sort by TimeGenerated asc
```

![image.png](image%2014.png)

→ `svc-automation@nexgenenergy.com`

#### **Q11:** After bypassing ABAC restrictions, the attacker accessed the Key Vault and retrieved a secret. What is the name of the secret that was retrieved?

```jsx
AzureDiagnostics_CL 
| where CallerIpAddress == "51.89.156.153"
```

![image.png](image%2015.png)

![image.png](image%2016.png)

→ `jessica-turner-cred` 

#### **Q12:** The attacker used the credentials from the Key Vault to authenticate as a high-privilege account. What is the user principal name of this account?

```jsx
SigninLogs_CL 
| where TimeGenerated >= datetime(2026-01-21T04:25:21Z)
| where IPAddress == "51.89.156.153"
```

![image.png](image%2017.png)

→ `jessica.turner@nexgenenergy.com`

### Persistence

#### **Q13:** The second service account added a new client secret to the BudgetPlannerApp to maintain persistent access. What is the Key ID of this secret?

```jsx
AuditLogs_CL 
| where InitiatedByIpAddress == "51.89.156.153"
| project ActivityDateTime, OperationName, Category, InitiatedByUser, TargetResources
```

![image.png](image%2018.png)

```json
[{"id": "e2f84a6c-7d9b-4c3e-a1f5-6b8d9e0c2a47", "displayName": "BudgetPlannerApp", "type": "ServicePrincipal", "modifiedProperties": [{"displayName": "KeyCredentials", "oldValue": "[]", "newValue": "[{\"keyId\": \"0309ccc7-c9ea-4b95-a8ee-e886b6c25422\"}]"}]}]
```

→ `0309ccc7-c9ea-4b95-a8ee-e886b6c25422` 

#### **Q14:** The high-privilege account created a time-limited credential for another user account. At what time was this credential created? (Hint: ActivityDateTime)

![image.png](image%2019.png)

```json
[{"id": "d1e73c5b-6f8a-4b2d-90e4-5a7c8d9f1e26", "displayName": "david.chen@nexgenenergy.com", "type": "User", "modifiedProperties": [{"displayName": "TemporaryAccessPass", "oldValue": "", "newValue": "H7k#mP2$nQ9x"}]}]
```

→`2026-01-21 04:56:50`

### Privilege Escalation

#### **Q15:** The first service account was added to a high-privilege group to escalate privileges. What group was the account added to?

```json
[{"id": "f3a95b7d-8e0c-4d4f-b2g6-7c9e0f1d3b58", "displayName": "Finance-Operations", "type": "Group", "modifiedProperties": [{"displayName": "Members", "oldValue": "[]", "newValue": "[\"svc-provisioner@nexgenenergy.com\"]"}]}]
```

→ `Finance-Operations`

#### **Q16:** To bypass ABAC restrictions, the attacker modified a resource tag. What is the tag key and value that was added to the resource?

```json
AzureActivity_CL 
| where CallerIpAddress == "51.89.156.153"
| project EventTimestamp, OperationName, Resource, ResourceType, Authorization
| order by EventTimestamp desc 
```

![image.png](image%2020.png)

```json
{"statusCode": "200", "tags": {"Environment": "Production", "CostCenter": "FIN001"}}
```

→ `CostCenter, FIN001`

### Lateral Movement

#### **Q17:** What is the second IP address used by the attacker during the final phase of the attack?

Ta đã có được thông tin từ lúc nãy:

```json
[{"id": "d1e73c5b-6f8a-4b2d-90e4-5a7c8d9f1e26", "displayName": "david.chen@nexgenenergy.com", "type": "User", "modifiedProperties": [{"displayName": "TemporaryAccessPass", "oldValue": "", "newValue": "H7k#mP2$nQ9x"}]}]
```

![image.png](image%2021.png)

→ [`david.chen@nexgenenergy.com`](mailto:david.chen@nexgenenergy.com) được đăng nhập với IP `176.31.90.129`

### Collection & Exfiltration

#### **Q18:** Using the temporary access pass, the attacker authenticated as the final target account. What is the name of the first file that was accessed?

Truy vết OfficeActivity_CL:

```json
OfficeActivity_CL 
| where UserKey == "d1e73c5b-6f8a-4b2d-90e4-5a7c8d9f1e26"
| order by ActivityDateTime desc
```

![image.png](image%2022.png)

![image.png](image%2023.png)

→ `Investor-Presentation-2026.pptx`

#### **Q19:** How many files in total were accessed by the attacker on the final target account?

→ `7`

### Attribution & MITRE Mapping

#### **Q20:** Based on the IOCs (Indicators of Compromise) identified in this investigation, what threat actor group is responsible for this attack?

![image.png](image%2024.png)

![image.png](image%2025.png)

Cả 2 địa chỉ IP điều tra từ đầu tới giờ đều thuộc họ **`Storm-0558`** 

#### **Q21:** What is the MITRE ATT&CK technique ID for the 'Illicit Consent Grant' attack pattern used in the initial compromise phase?

![image.png](image%2026.png)

![image.png](image%2027.png)

→ **`T1528:** Steal Application Access Token.`

Trong OAuth Illicit Consent Grant, attacker dụ người dùng cấp quyền cho ứng dụng độc hại, sau đó lợi dụng access token để truy cập tài nguyên được cấp quyền.

#### **Q22:** What is the MITRE ATT&CK technique ID for the 'Persistence' phase where the attacker created a Temporary Access Pass?

![image.png](image%2028.png)

![image.png](image%2029.png)

MITRE mô tả kỹ thuật này bao gồm việc attacker đăng ký phương thức MFA do chúng kiểm soát để duy trì quyền truy cập vào tài khoản bị compromise.

→ `T1556`

### Detection Engineering

#### **Q23:** What is the operation name recorded in the AzureDiagnostics logs when a secret is successfully retrieved from a Key Vault?

![image.png](image%2030.png)

→ `SecretGet` 

### Mitigation & Prevention

#### **Q24:** What authentication control, if enabled on the initial compromised user's account, would have prevented the attacker from granting consent to the malicious application?

![image.png](image%2031.png)

Đây là thiết lập trong Microsoft Entra ID nhằm vô hiệu hóa quyền tự cấp consent của người dùng đối với ứng dụng:

- Người dùng thông thường không thể tự chấp thuận quyền truy cập cho ứng dụng.
- Yêu cầu cấp quyền phải được administrator xem xét và phê duyệt.
- Giảm nguy cơ OAuth Consent Phishing.

#### **Q25:** What is the default maximum validity period (in hours) for a Temporary Access Pass in Microsoft Entra ID?

![image.png](image%2032.png)

## Tổng quan timeline

Ngày **January 21, 2026**, NexGen Energy bị xâm nhập thông qua một chiến dịch phishing kết hợp với OAuth Consent Phishing. Attacker lợi dụng tài khoản nhân viên Finance, thiết lập quyền truy cập ứng dụng độc hại, sau đó pivot qua nhiều service account và tài khoản đặc quyền để tiếp cận các tài nguyên Azure và dữ liệu nội bộ.

### Attack Timeline

| Thời gian (UTC) | Giai đoạn | Hoạt động |
| --- | --- | --- |
| Trước 02:06:14 | **Initial Access** | Attacker sử dụng IP `51.89.156.153` gửi các email phishing giả mạo đồng nghiệp. Sau khi chiếm quyền truy cập tài khoản `marcus.reid@nexgenenergy.com`, attacker tiếp tục gửi 3 email phishing đến các nhân viên khác. |
| 02:06:14 | **Initial Access – OAuth Consent** | Tài khoản `marcus.reid@nexgenenergy.com` cấp quyền consent cho ứng dụng độc hại `BudgetPlannerApp`. Ứng dụng yêu cầu 5 permissions: `User.Read.All`, `Files.Read.All`, `Mail.Read`, `Notes.Read.All` và `Files.ReadWrite.All`. |
| 02:25:21 | **Initial Access – Internal Phishing** | Attacker sử dụng tài khoản Marcus upload tài liệu `Immediate_Review.doc` lên SharePoint tại Finance site nhằm phục vụ quá trình phát tán phishing trong nội bộ. |
| Sau khi chiếm quyền Marcus | **Discovery** | Attacker truy cập OneDrive của nạn nhân, khám phá các file và tìm thấy hai PowerShell scripts: `Provisioning-Script.ps1` và `cleanup-logs.ps1`. Trong đó, `Provisioning-Script.ps1` là script được xác định là chứa credentials của service account. |
| Giai đoạn Discovery | **Resource Enumeration** | Attacker sử dụng IP `51.89.156.153` và credentials của `svc-provisioner@nexgenenergy.com` để khám phá Azure resources, bao gồm Resource Groups và Automation Account `AutomateOps`. |
| Sau khi truy cập Automation Account | **Credential Access** | Attacker khám phá Runbook trong `AutomateOps`, thu thập credentials và tiếp tục compromise service account thứ hai: `svc-automation@nexgenenergy.com`. |
| Trong quá trình truy cập Azure | **ABAC Restrictions** | Attacker gặp các hạn chế truy cập liên quan đến `kv-financecore` và `RG-FinanceCore`. Sau đó, attacker thay đổi resource tag, bổ sung `CostCenter=FIN001` nhằm vượt qua điều kiện truy cập ABAC. |
| Trong quá trình hậu khai thác | **Privilege Escalation** | Attacker thêm service account đầu tiên `svc-provisioner@nexgenenergy.com` vào nhóm đặc quyền `Finance-Operations`. |
| 04:25:21 | **Credential Access** | Azure Activity ghi nhận `svc-provisioner@nexgenenergy.com` thực hiện thao tác đọc metadata của secret `jessica-turner-cred` trong Key Vault `kv-financecore`. Các Key Vault diagnostic logs tiếp tục ghi nhận request `SecretGet` thành công đối với secret này. |
| Sau khi truy xuất secret | **Credential Access – Account Compromise** | Attacker sử dụng credentials lấy được để đăng nhập bằng tài khoản đặc quyền `jessica.turner@nexgenenergy.com`, tiếp tục mở rộng quyền kiểm soát trong tenant. |
| Trong giai đoạn Persistence | **Persistence** | Service account thứ hai `svc-automation@nexgenenergy.com` thêm client secret mới vào `BudgetPlannerApp`, với Key ID `0309ccc7-c9ea-4b95-a8ee-e886b6c25422`, nhằm duy trì quyền truy cập ứng dụng. |
| 04:56:50 | **Persistence – Temporary Access Pass** | Tài khoản đặc quyền tạo Temporary Access Pass cho `david.chen@nexgenenergy.com`, thiết lập thêm một phương thức xác thực để duy trì khả năng truy cập tài khoản. |
| Sau 04:56:50 | **Lateral Movement** | Attacker sử dụng Temporary Access Pass để đăng nhập vào tài khoản `david.chen@nexgenenergy.com` từ IP thứ hai `176.31.90.129`, có vị trí địa lý ghi nhận tại Beijing, China. |
| Giai đoạn cuối | **Collection & Exfiltration** | Attacker sử dụng tài khoản David truy cập dữ liệu SharePoint/OneDrive. File đầu tiên được xác định là `Investor-Presentation-2026.pptx`. Tổng cộng có 7 file được truy cập. |

### Attack Chain

**1. Initial Access:** Phishing email → Account Compromise → Illicit OAuth Consent Grant.

**2. Discovery:** SharePoint Upload → OneDrive Enumeration → Credential Discovery.

**3. Credential Access:** Service Account Compromise → Automation Account Enumeration → Key Vault Secret Retrieval.

**4. Persistence:** OAuth Application Client Secret → Temporary Access Pass.

**5. Privilege Escalation:** Service Account Group Membership Modification → ABAC Resource Tag Modification.

**6. Lateral Movement:** Authentication through Temporary Access Pass → Compromise of `david.chen@nexgenenergy.com`.

**7. Collection:** SharePoint/OneDrive File Access → Access to 7 confidential files.

### Indicators of Compromise (IOCs)

| IOC Type | Value |
| --- | --- |
| Initial attacker IP | `51.89.156.153` |
| Secondary attacker IP | `176.31.90.129` |
| Initial compromised account | `marcus.reid@nexgenenergy.com` |
| First service account | `svc-provisioner@nexgenenergy.com` |
| Second service account | `svc-automation@nexgenenergy.com` |
| High-privilege account | `jessica.turner@nexgenenergy.com` |
| Final target account | `david.chen@nexgenenergy.com` |
| Malicious OAuth application | `BudgetPlannerApp` |
| Automation Account | `AutomateOps` |
| Key Vault | `kv-financecore` |
| Retrieved secret | `jessica-turner-cred` |
| Malicious SharePoint document | `Immediate_Review.doc` |
| Final accessed file | `Investor-Presentation-2026.pptx` |
|  |  |

### Kết luận

Cuộc tấn công cho thấy attacker đã lợi dụng sự tin tưởng của người dùng đối với email nội bộ và cơ chế OAuth consent để thiết lập quyền truy cập ban đầu vào môi trường Microsoft 365 và Entra ID.

Sau khi chiếm được tài khoản nhân viên, attacker mở rộng phạm vi xâm nhập bằng cách khai thác credentials lưu trong OneDrive và Azure Automation Runbook, compromise nhiều service account, truy cập Key Vault và sử dụng các cơ chế quản lý danh tính như client secret và Temporary Access Pass để duy trì quyền truy cập.

Đồng thời, attacker thực hiện thay đổi group membership và resource tags để mở rộng quyền truy cập vào các tài nguyên bị giới hạn bởi ABAC. Ở giai đoạn cuối, attacker sử dụng Temporary Access Pass để chuyển sang tài khoản `david.chen@nexgenenergy.com` và truy cập tổng cộng 7 file.

**Đánh giá tổng thể:** Incident ảnh hưởng đến nhiều lớp bảo mật của hệ sinh thái Microsoft, bao gồm Identity Security, OAuth Application Security, Azure Resource Access Control và Microsoft 365 Data Protection. Việc phối hợp các biện pháp kiểm soát OAuth consent, bảo vệ credentials, giới hạn quyền service account, giám sát ABAC và tăng cường kiểm soát xác thực là cần thiết để ngăn chặn những chuỗi tấn công tương tự.