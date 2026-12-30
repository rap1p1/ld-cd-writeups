# Rogue Azure

## Scenario

On November 14, 2025, security monitoring detected suspicious authentication activity in the Azure tenant, with anomalous sign-in patterns from multiple geographic locations. Shortly after, automated alerts flagged unauthorized administrative actions and configuration changes within the environment.

You have been provided with Azure sign-in logs, audit logs, and storage access logs from the affected tenant. Your mission is to investigate the incident, determine how the attacker gained initial access, identify what persistence mechanisms were established, document any privilege changes, and confirm whether sensitive data was accessed or exfiltrated.

Investigate the supplied logs in your assigned Microsoft Sentinel workspace using **`InteractiveSignIns_CL`**, **`AuditLogs_CL`** and **`StorageBlobLogs_CL`**. 

Set the query time picker to **Last 7 days** to include this session’s ingested records. Use **`EventTime`** in the sign-in and audit tables to investigate the November 14, 2025 incident timeline.

## Questions

### Initial Access

#### **Q1:** The investigation begins by analyzing a password spray attack that targeted several users in the primary tenant. What IP address did the attacker originate the password spray attack from?

Lọc số lần đăng nhập thất bại, count tổng số lần đăng nhập dựa trên địa chỉ IP, sau đó distinct count username bị nhắm đến:

```jsx
InteractiveSignIns_CL
| where Status == "Failure"
| where isnotempty(IPAddress)
| summarize
    FailedAttempts = count(),
    TargetedUsers = dcount(Username),
    Usernames = make_set(Username, 100),
    FirstSeen = min(EventTime),
    LastSeen = max(EventTime)
    by IPAddress
```

![image.png](image.png)

Vào November 14, 2025, lượt truy cập từ IP `52.59.240.166` thất bại được ghi lại 31 lần nhắm tới 2 tài khoản `lwilliams@compliantsecure.store` và `mharmon@compliantsecure.store` 

#### **Q2:** After numerous failed attempts, the attacker successfully gained access to an account. What is the username of the first account that was compromised?

```jsx
InteractiveSignIns_CL
| where Status == "Success"
| where IPAddress == "52.59.240.166"
| where Username in ("lwilliams@compliantsecure.store","mharmon@compliantsecure.store")
```

![image.png](image%201.png)

Attacker đã đăng nhập thành công vào Azure AD Graph với username `mharmon@compliantsecure.store` thông qua `Azure Active Directory PowerShell` vào `11/14/2025, 9:56:25.000 PM` , ngay sau thời gian last seen đăng nhập thất bại ta query ở trên.

### Command and Control

#### **Q3:** After the initial compromise, which new source IP did the attacker use for a successful sign-in to the account identified in Q2, before carrying out persistence and privilege-escalation activity?

Lọc logs đăng nhập thành công sau thời gian trên:

```jsx
InteractiveSignIns_CL
| where Status == "Success"
| where Username == "mharmon@compliantsecure.store"
| where EventTime > datetime('2025-11-14T21:56:25Z')
| project EventTime, IPAddress, Username, Resource, Application
```

![image.png](image%202.png)

Lần này thì Attacker đã sử dụng Microsoft Azure CLI thực hiện truy cập vào Azure Resource Manager với IP `52.221.180.165`

#### **Q4:** From which country did the successful sign-in originate when the attacker pivoted to their secondary infrastructure for post-exploitation activities?

![image.png](image%203.png)

→ `Singapore`

### Persistence

#### **Q5:** To establish persistence, the attacker registered malicious applications. What is the name of the first application they created?

Ta sẽ tập trung vào hoạt động từ `52.221.180.165`

```jsx
AuditLogs_CL 
| where EventTime > datetime('2025-11-14T21:56:25Z')
| where IPAddress == "52.221.180.165"
```

![image.png](image%204.png)

Attacker thêm vào 2 application mới lần lượt là `OfficeRead` và `VaultApp`, sau đó là thêm tài khoản `lwilliams@compliantsecure.store` (tài khoản bị nhắm tới password spray) vào `Global Administrator`

#### **Q6:** The attacker created a second application to ensure persistent access, this one intended to access directory information. What is the name of this second

→ `VaultApp`

### Privilege Escalation

#### **Q7:** To create a redundant backdoor, the attacker used the compromised administrator account to elevate the privileges of another user. What is the User Principal Name of the account that had its privileges escalated?

→ `lwilliams@compliantsecure.store`

#### **Q8:** What highly privileged role was assigned to the second user account to grant it administrative control over the tenant?

→ `Global Administrator`

### Collection & Exfiltration

#### **Q9:** The attacker's final objective was data exfiltration. They targeted a specific storage resource to access sensitive files. What is the name of the storage account they accessed?

```jsx
StorageBlobLogs_CL 
| where CallerIpAddress contains "52.221.180.165"
```

![image.png](image%205.png)

→ **`mainstoragestore01`**

#### **Q10:** What is the filename, including its extension, of the file downloaded by the attacker from the storage account identified in Q9? Copy the filename exactly as it appears in the logs; do not include the path.

![image.png](image%206.png)

→ `Confidintal.png`

## Tổng quan Timeline

Ngày **November 14, 2025**, attacker thực hiện một cuộc tấn công vào Azure tenant `compliantsecure.store`, bắt đầu bằng password spraying, sau đó chiếm quyền truy cập tài khoản, thiết lập persistence thông qua Application Registration, leo thang đặc quyền và cuối cùng truy cập dữ liệu trên Azure Blob Storage.

| Thời gian | Giai đoạn | Hoạt động |
| --- | --- | --- |
| November 14, 2025 – Trước 21:56:25 | **Initial Access** | Attacker từ IP `52.59.240.166` thực hiện 31 lần đăng nhập thất bại, nhắm đến hai tài khoản `lwilliams@compliantsecure.store` và `mharmon@compliantsecure.store`. |
| 21:56:25 | **Initial Access** | Attacker đăng nhập thành công vào tài khoản `mharmon@compliantsecure.store` thông qua Azure Active Directory PowerShell, truy cập resource Windows Azure Active Directory (Azure AD Graph). |
| Sau 21:56:25 | **Command and Control** | Attacker sử dụng IP mới `52.221.180.165`, có nguồn gốc từ Singapore, đăng nhập thành công vào tài khoản `mharmon@compliantsecure.store` thông qua Microsoft Azure CLI để truy cập Azure Resource Manager. |
| 23:35:14 | **Persistence** | Attacker tạo Application Registration đầu tiên mang tên `OfficeRead`, sau đó cập nhật thuộc tính `RequiredResourceAccess`. |
| 23:35:52 | **Persistence** | Attacker tạo Application Registration thứ hai mang tên `VaultApp`, đồng thời thiết lập thông tin xác thực thông qua Certificates and Secrets Management. |
| 23:36:12 | **Persistence** | Attacker cập nhật `RequiredResourceAccess` của `VaultApp`, cấu hình các quyền truy cập tài nguyên directory. |
| 23:36:43 | **Persistence** | Attacker tạo Service Principal cho `VaultApp`, giúp ứng dụng có danh tính trong tenant. |
| 23:38:03 | **Privilege Escalation** | Sử dụng tài khoản `mharmon@compliantsecure.store`, attacker thêm `lwilliams@compliantsecure.store` vào role `Global Administrator`, tạo thêm một tài khoản có đặc quyền quản trị tenant. |
| Sau các hoạt động trên | **Collection & Exfiltration** | Từ IP `52.221.180.165`, attacker truy cập storage account `mainstoragestore01`, liệt kê containers và blobs, sau đó thực hiện `GetBlob` thành công đối với file `Confidintal.png` trong container `conf-images`. |

### Kết luận

Cuộc tấn công bắt đầu bằng kỹ thuật **Password Spraying** nhằm chiếm quyền truy cập tài khoản `mharmon@compliantsecure.store`. Sau khi có được quyền truy cập ban đầu, attacker chuyển sang hạ tầng khác tại Singapore và sử dụng Microsoft Azure CLI để thực hiện các hoạt động hậu khai thác.

Attacker thiết lập persistence bằng cách tạo hai Application Registration (`OfficeRead` và `VaultApp`), cấu hình thông tin xác thực và đăng ký Service Principal. Tiếp đó, attacker thực hiện privilege escalation bằng cách cấp role `Global Administrator` cho tài khoản `lwilliams@compliantsecure.store`.

Cuối cùng, attacker truy cập Azure Blob Storage và thực hiện thao tác đọc thành công file `Confidintal.png` từ storage account `mainstoragestore01`.