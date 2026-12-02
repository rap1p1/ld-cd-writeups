# Kerberoasted

Detect, analyze, and respond to Kerberoasting attacks by investigating Kerberos logs, identifying compromised accounts, and uncovering attacker persistence methods.

### Scenario

As a diligent cyber threat hunter, your investigation begins with a hypothesis: 'Recent trends suggest an upsurge in Kerberoasting attacks within the industry. Could your organization be a potential target for this attack technique?' This hypothesis lays the foundation for your comprehensive investigation, starting with an in-depth analysis of the domain controller logs to detect and mitigate any potential threats to the security landscape.

Note: Your Domain Controller is configured to audit Kerberos Service Ticket Operations, which is necessary to investigate kerberoasting attacks. Additionally, Sysmon is installed for enhanced monitoring.

### Questions

**Q1:** To mitigate Kerberoasting attacks effectively, we need to strengthen the encryption Kerberos protocol uses. What encryption type is currently in use within the network?

Kiểm tra các event.code nào đang có trong index để điều tra:

```jsx
index=kerberoasted
| stats count by event.code event.action
| sort - count
```

![image.png](image.png)

```jsx
index=kerberoasted and event.code=4769
```

winlog.event_data.TicketEncryptionType

![image.png](image%201.png)

![image.png](image%202.png)

0x17 nghĩa là Kerberos vẫn đang dùng giao thức mã hóa RC4, quá lỗi thời

```jsx
index=kerberoasted and event.code=4769
| stats count by winlog.event_data.TicketEncryptionType
```

![image.png](image%203.png)

Khả năng toàn bộ máy trong môi trường lab đều đang dùng phương thức mã hóa ticket này

→ `0x17`

**Q2:** What is the username of the account that sequentially requested Ticket Granting Service (TGS) for two distinct application services within a short timeframe?

```jsx
index="kerberoasted" AND event.code=4769
| bucket span=1s _time
| stats values(winlog.event_data.ServiceName) as Services dc(winlog.event_data.ServiceName) as DistinctServices count by winlog.event_data.TargetUserName _time 
| where DistinctServices > 1
```

Dùng bucket span=1s _time để gom events ghi lại trong cùng 1 giây.

Thêm winlog.event_data.ServiceName vào stats cùng với đó là đếm distinct counts dc(winlog.event_data.ServiceName) as DistinctServices để lọc các events có thể ghi lại nhiều services bị trùng.

![image.png](image%204.png)

Query thu được 23 kết quả, trong đó có 1 kết quả đáng chú ý.

`johndoe@CYBERCACTUS.LOCAL`  request TGS đến `FileShareService` và `SQLService` .

**Q3:** We must delve deeper into the logs to pinpoint any compromised service accounts for a comprehensive investigation into potential successful kerberoasting attack attempts. Can you provide the account name of the compromised service account?

```jsx
index="kerberoasted" event.code=4769 @timestamp > "2023-10-16T07:37:34.000+00:00"
| stats count by winlog.event_data.TargetUserName
```

Lọc event 4624 để kiểm tra những lần đăng nhập thành công sau khoảng thời gian tìm được ở câu trên.

![image.png](image%205.png)

Thấy SQLService đã được ghi lại đăng nhập thành công 5 lần sau khi bị `johndoe@CYBERCACTUS.LOCAL`  request TGS và `SQLService`.

Điều này càng củng cố khả năng SQLService đã bị xâm nhập thành công.

**Q4:** To track the attacker's entry point, we need to identify the machine initially compromised by the attacker. What is the machine's IP address?

```jsx
index="kerberoasted" event.code=4624 @timestamp > "2023-10-16T07:37:34.000+00:00" winlog.event_data.TargetUserName = "SQLService"
| stats count by winlog.event_data.IpAddress
```

![image.png](image%206.png)

Cả 5 lần đăng nhập đều từ IP `10.0.0.154` 

**Q5:** To understand the attacker's actions following the login with the compromised service account, can you specify the service name installed on the Domain Controller (DC)?

Tập trung vào Windows **`Event ID 7045`**, logs ghi lại những lần tạo service mới.

```jsx
index="kerberoasted" event.code=7045 @timestamp > "2023-10-16T07:37:34.000+00:00" host=DC01
```

![image.png](image%207.png)

1. **`iOOEDsXjWeGRAyGl`** at 07:48:10.484
2. **`YeDIRrUiXDmvRLyq`** at 07:57:12.322

Cả 2 service đều được cài đặt trên máy DC01 dưới `LocalSystem` , càng thấy rõ hơn độ nghiêm trọng.

**Q6:** To grasp the extent of the attacker's intentions, What's the complete registry key path where the attacker modified the value to enable Remote Desktop Protocol (RDP)?

Giờ kiểm tra ID 1 để xem có process nào ghi lại commandline không:

```jsx
index="kerberoasted" event.code=1 @timestamp > "2023-10-16T07:37:34.000+00:00" host=DC01
| table _time winlog.event_data.CommandLine
```

![image.png](image%208.png)

```jsx
reg  add "hklm\system\currentcontrolset\control\terminal server" /f /v fDenyTSConnections /t REG_DWORD /d 0
```

- **`reg add`**: adds or modifies registry entries.
- **`"hklm\system\currentcontrolset\control\terminal server"`**: registry path của HKEY_LOCAL_MACHINE (HKLM).
- **`/v fDenyTSConnections`**: Giá trị bị thay đổi. **`fDenyTSConnections`** quyết định RDP connections có được phép hay không. Thường giá trị này được set = 1 (RDP disabled).
- **`/d 0`**: set giá trị về 0 0, bật RDP trên máy.
- **`/f`**: force thay đổi, bỏ qua yêu cầu confirm.

![image.png](image%209.png)

Attacker còn modify firewall để đảm bảo các phương thức remote vào máy DC01 thành công.

**Q7:** To create a comprehensive timeline of the attack, what is the UTC timestamp of the first recorded Remote Desktop Protocol (RDP) login event?

```jsx
index="kerberoasted" event.code=4624 @timestamp > "2023-10-16T07:37:34.000+00:00" host=DC01 winlog.event_data.LogonType=10
```

LogonType = 10 là kiểu đăng nhập qua Remote Desktop.

![image.png](image%2010.png)

Lần RDP vào thành công đầu tiên là vào `2023-10-16 07:50:29.151` , đáng chú ý cả 2 events đều có timestamp giống hệt nhau.

**Q8:** To unravel the persistence mechanism employed by the attacker, what is the name of the WMI event consumer responsible for maintaining persistence?
WMI được Sysmon ghi lại dưới 3 events nổi bật: 19 20 21, tương ứng với Filter, Consumer và FiltertoConsumer 

```jsx
index="kerberoasted" event.code IN (19,20,21) @timestamp > "2023-10-16T07:37:34.000+00:00" host=DC01
```

![image.png](image%2011.png)

Consumer được đặt tên là `Updater` 

**Q9:** Which class does the WMI event subscription filter target in the WMI Event Subscription you've identified?

![image.png](image%2012.png)

Filter này gọi tới Consumer `Updater` ta vừa tìm thấy vừa rồi

```jsx
Query:  "SELECT * FROM __InstanceCreationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_NTLogEvent' AND Targetinstance.EventCode = '4625' And Targetinstance.Message Like '%johndoe%'"
```

Truy vấn này cho thấy WMI nhắm đến **`Win32_NTLogEvent`** cho phép attacker theo dõi những events cụ thể. Trong trường hợp này, filter được thiết lập để kích hoạt khi phát hiện một lần đăng nhập thất bại (**`EventCode 4625`**) có chứa tên người dùng **`johndoe`** trong thông báo.

Bằng cách nhắm đến lớp **`Win32_NTLogEvent`**, kẻ tấn công có thể khiến consumer WMI độc hại của chúng thực thi mỗi khi xảy ra lần đăng nhập thất bại đối với tài khoản **`johndoe`**. Cơ chế này có thể phục vụ nhiều mục đích, chẳng hạn như kích hoạt các nỗ lực khai thác tiếp theo, ghi lại những lần thử dò mật khẩu thất bại để sử dụng sau, hoặc che giấu sự hiện diện bằng cách thao túng logs để phản ứng với các lần truy cập thất bại.