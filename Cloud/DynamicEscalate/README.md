# DynamicEscalate

## Scenario

Something feels off. A few users in your organization have recently gained access to sensitive resources through what appears to be legitimate Azure AD group membership. The security team flagged unexpected membership in a dynamic group. Determine how the account became eligible for enrollment and who performed the preceding changes.

Using Microsoft Sentinel and the supplied mail, sign-in, and directory audit logs, reconstruct the timeline and determine whether the activity was an administrative misstep or a calculated privilege escalation attempt.

## Questions

### Initial Access

#### **Q1:** While reviewing Microsoft Sentinel logs during an investigation into suspicious changes, you pivot to Exchange message-trace for the lure. Which email Subject line confirmed the phishing message that kicked off the attack?

```json
MTSummaryMessage_CL 
| order by OriginTimestampUtc desc
```

![image.png](image.png)

Chuỗi tấn công bắt đầu từ email phishing từ [`security-noreply@micr0soft-accounts.com`](mailto:security-noreply@micr0soft-accounts.com) , domain [`micr0soft-accounts.com`](http://micr0soft-accounts.com/) dùng micr0soft nhiều khả năng là phục vụ cho masquerading để phishing.

```json
<4f7a9c2e-6b83-4d91-a5e8-3c7f92b41056@phish-relay7.suspicious-domain.tk>
```

#### **Q2** Correlating mail delivery with Azure AD logs, identify the first sign-in that used the device-code flow. What are the **authentication protocol** and **client application** value recorded in the **sign-in log**?

Lọc đăng nhập của reciepent sau khi nhận email phishing:

```json
InteractiveSignIns_CL 
| where Username contains "rudolph.emma@compliantsecure.store"
```

![image.png](image%201.png)

Đáng chú ý ở đây là luồng xác thực sử dụng `deviceCodeFlow`, `Token Protection=Unbound`, `StatusCode=1002`

Theo tài liệu Microsoft:

- `Bound`: Token được ràng buộc với trạng thái thiết bị.
- `Unbound`: Phiên đăng nhập không sử dụng cơ chế device-bound token.
- `1002`: Không có Microsoft Entra ID device state trong request.

→ `deviceCode, Mobile Apps and Desktop clients`

#### **Q3** Geo-enrichment shows the sign-in came from an unfamiliar location. What **public IP address** presented the stolen token?

![image.png](image%202.png)

→ `18.194.240.33`

#### **Q4** Precise timing is critical for scoping the blast radius. What **UTC timestamp (24-hour UTC)** marks the attacker’s first successful device-code sign-in?

→ `2025-07-11 16:50`

### Persistence

#### **Q5:** Minutes later, logs show a new external identity being invited. What **guest UPN** did the attacker create for persistence?

```json
UnifiedAuditLogs_CL 
| where UserId contains "rudolph"
| where Operation contains "add"
```

![image.png](image%203.png)

→ `nilafe8896_hosintoy.com#EXT#@cydefstg.onmicrosoft.com`

### Privilege Escalation

#### **Q6:** Still tracking the guest’s lifecycle, you notice it being ‘groomed’ to satisfy a dynamic-group rule. List the **two attributes and their new values** set on the guest account.

![image.png](image%204.png)

Attacker chuyển giá trị của tài khoản từ Germany sang US để dễ lẫn tránh.

→ `Country=US, Department=Operations`

#### **Q7:** After the attribute changes in Q6, identify the group that automatically enrolled the guest and the application recorded as the actor for that group-add event. Report the group’s **DisplayName** and the actor’s **application name**, in that order—not an object ID or the actor’s type. If the group name is missing from **`AuditLogs_CL`**, inspect the matching event’s **`AuditData`** in **`UnifiedAuditLogs_CL`**.

```json
UnifiedAuditLogs_CL 
| where AuditData contains "nilafe8896_hosintoy.com#EXT#@cydefstg.onmicrosoft.com"
```

![image.png](image%205.png)

![image.png](image%206.png)

→ `Operations, Microsoft Approval Management`

## **Tổng quan tmeline**

Cuộc tấn công bắt đầu bằng chiến dịch phishing, trong đó attacker sử dụng email giả mạo Microsoft với địa chỉ gửi `security-noreply@micr0soft-accounts.com`. Tên miền `micr0soft-accounts.com` sử dụng số `0` thay thế chữ `o` nhằm giả dạng tên miền Microsoft, đánh lừa người dùng.

Sau khi nạn nhân Rudolph Emma nhận email, attacker lợi dụng **Device Code Authentication Flow** để thực hiện xác thực bằng tài khoản của nạn nhân. Đăng nhập thành công được ghi nhận từ địa chỉ IP `18.194.240.33` tại Frankfurt, Đức vào **2025-07-11 16:50 UTC**. Phiên đăng nhập sử dụng giao thức `deviceCode` thông qua ứng dụng `Mobile Apps and Desktop clients`, đồng thời không có cơ chế Token Protection ràng buộc phiên đăng nhập với thiết bị.

Sau khi chiếm được quyền truy cập tài khoản, attacker tiếp tục thực hiện các hành động nhằm duy trì quyền truy cập và mở rộng đặc quyền:

1. **Persistence – Tạo danh tính bên ngoài:** Attacker mời một tài khoản Guest mới vào tenant với UPN `nilafe8896_hosintoy.com#EXT#@cydefstg.onmicrosoft.com`, tạo thêm một danh tính có thể được sử dụng để truy cập môi trường tổ chức.

2. **Privilege Escalation – Thay đổi thuộc tính tài khoản:** Attacker chỉnh sửa hai thuộc tính của tài khoản Guest: `Country = US` và `Department = Operations`. Đây là bước quan trọng nhằm khiến tài khoản thỏa mãn điều kiện của một Dynamic Group được cấu hình dựa trên các thuộc tính này.

3. **Automatic Group Enrollment – Tự động gia nhập nhóm:** Sau khi các thuộc tính được cập nhật, tài khoản Guest tự động được thêm vào Dynamic Group có tên `Operations`. Sự kiện ghi nhận ứng dụng `Microsoft Approval Management` là actor thực hiện thao tác thêm thành viên. Đây là hoạt động tự động đánh giá và áp dụng quy tắc membership của Dynamic Group.

### **Nhận định**

Đây có dấu hiệu của một cuộc tấn công **Calculated Privilege Escalation thông qua Dynamic Group Membership Manipulation**, thay vì một lỗi cấp quyền trực tiếp.

Attacker không cần trực tiếp chỉnh sửa membership của nhóm đặc quyền. Thay vào đó, attacker kiểm soát một tài khoản Guest và thay đổi các thuộc tính của tài khoản để đáp ứng điều kiện membership đã được định nghĩa sẵn trong Dynamic Group. Azure AD/ Microsoft Entra ID sau đó tự động đưa tài khoản vào nhóm tương ứng.

Điểm đáng chú ý là cơ chế Dynamic Group vốn được thiết kế để tự động quản lý thành viên dựa trên thuộc tính người dùng, nhưng khi các thuộc tính này có thể bị thay đổi bởi một danh tính không đáng tin cậy, chúng có thể trở thành một con đường leo thang đặc quyền.