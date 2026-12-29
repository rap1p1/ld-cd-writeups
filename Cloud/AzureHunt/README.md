# AzureHunt

## Scenario

A finance company's Azure environment has flagged multiple failed login attempts from an unfamiliar geographic location, followed by a successful authentication. Shortly after, logs indicate access to sensitive Blob Storage files and a virtual machine start action. Investigate authentication logs, storage access patterns, and VM activity to determine the scope of the compromise.

## Questions

**Q1: As a US-based company, the security team has observed significant suspicious activity from an unusual country. What is the name of the country from which the attack originated?**

Ở lab này ta sẽ được làm việc với 3 loại logs thuộc Azure: Active Directory (AD) Logs, Activity Logs, and Blob Logs.

**`AD Logs`** capture authentication and authorization events, providing insights into login attempts, account lockouts, and credential usage, which are vital in detecting unauthorized access. 

**`Activity Logs`** record operations on Azure resources, such as virtual machine creation, network configuration changes, and administrative actions, helping to track any unauthorized modifications.

 **`Blob Logs`** monitor access to Azure Blob Storage, highlighting data uploads, downloads, and deletions, which can reveal attempts at data exfiltration or tampering.

![image.png](image.png)

Trong bối cảnh lab, môi trường hệ thống nằm ở US, nhưng lượng logs từ `Germany` lại chiếm nhiều thứ 2, khoanh vùng được kết quả.

**Q2: To establish an accurate incident timeline, what is the timestamp of the initial activity originating from the country?**

![image.png](image%201.png)

![image.png](image%202.png)

Event ghi nhận user [alice@cybercactus.onmicrosoft.com](mailto:alice@cybercactus.onmicrosoft.com) đã thực hiện xác thực vào hệ thống qua Azure Portal và truy cập vào Windows Azure Service Management API thành công có kết quả success, source ip là `85.203.15.6`

**Q3: To assess the scope of compromise, we must determine the attacker's entry point. What is the display name of the compromised user account?**

→ `alice`

**Q4: To gain insights into the attacker's tactics and enumeration strategy, what is the name of the script file the attacker accessed within blob storage?**

```jsx
azure.eventhub.operationName : "GetBlob"
```

![image.png](image%203.png)

→ `service-config.ps1`

**Q5: For a detailed analysis of the attacker's actions, what is the name of the storage account housing the script file?**

![image.png](image%204.png)

→ `cactusstorage2023`

**Q6: Tracing the attacker's movements across our infrastructure, what is the User Principal Name (UPN) of the second user account the attacker compromised?**

```jsx
source.geo.country_name.keyword : Germany AND event.action: *sign*
```

![image.png](image%205.png)

→ `it.admin1@cybercactus.onmicrosoft.com`

**Q7: Analyzing the attacker's impact on our environment, what is the name of the Virtual Machine (VM) the attacker started?**

```jsx
event.action: *virtual*
```

![image.png](image%206.png)

→ `DEV01VM` 

**Q8: To assess the potential data exposure, what is the name of the database exported?**

```jsx
event.action: *sql*
```

![image.png](image%207.png)

→ `CACTUSDBSERVER/DATABASES/CUSTOMERDATADB`

**Q9: In your pursuit of uncovering persistence techniques, what is the display name associated with the user account you have discovered?**

Quay ngược về điều tra sự kiện đăng nhập từ Germany, ta còn tìm được một user tên IT Support được đăng nhập vào hệ thống:

![image.png](image%208.png)

```jsx
event.action: *Add user*
```

![image.png](image%209.png)

→ `IT_Support@cybercactus.onmicrosoft.com` được tạo bởi `it.admin1@cybercactus.onmicrosoft.com`

**Q10: The attacker utilized a compromised account to assign a new role. What role was granted?**

```jsx
event.action: *role*
```

![image.png](image%2010.png)

![image.png](image%2011.png)

`role_defination_id=8e3af657a8ff443ca75c2fe8c4bcb635` 

![image.png](image%2012.png)

Đây là role owner, user được cấp có `principle_id=2189dab35b0a436f870e5e99ae4cca6b` , chính là tài khoản IT_Support vừa được tạo.

**Q11: For a comprehensive timeline and understanding of the breach progression, What is the timestamp of the first successful login recorded for this user account?**

```jsx
event.action: *sign* and user.full_name: "IT Support"
```

![image.png](image%2013.png)

→ `2023-10-06 07:30`