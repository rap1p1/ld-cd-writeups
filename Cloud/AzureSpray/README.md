# AzureSpray

## Scenario

A mid-sized technology company called **Compliant Secure,** with 50 employees, has recently migrated to Microsoft 365. During a routine security review, the SOC team discovered suspicious authentication patterns.

As a SOC analyst, you've been tasked with investigating these authentication anomalies, implementing detection mechanisms, and hardening the Azure AD environment against

## Questions

### Initial Attack Detection

#### **Q1:** During the initial investigation, you notice a pattern of failed authentication attempts. What is the most common **Result Type** associated with password spray attacks in Azure AD sign-in logs?

![image.png](image.png)

→ `50126` 

Thông thường các sự kiện đăng nhập thất bại của Azure AD sẽ mang giá trị 50126 (Sai thông tin đăng nhập).

#### **Q2:** Analyzing the sign-in logs, you identify multiple source IP addresses attempting authentication. Which IP address had the highest number of failed login attempts during the attack window?

```json
SigninLogs_CL
| where ResultSignature contains "fail"
| summarize count() by IPAddress
```

![image.png](image%201.png)

→ `3.123.15.9`

#### **Q3:** The attacker appears to be using a specific user agent string across all spray attempts. What is the user agent string identified in the attack?

```json
SigninLogs_CL
| where ResultSignature contains "fail"
| summarize count() by UserAgent
```

![image.png](image%202.png)

→ `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Safari/537.36`

#### **Q4:** Smart Lockout events are crucial for identifying password spray victims. What is the specific sign-in error code that indicates an account has been locked out by Azure AD Smart Lockout?

```json
SigninLogs_CL
| where ResultSignature contains "fail"
| summarize count() by ResultType, ResultDescription
```

![image.png](image%203.png)

→ **`50053`** tương ứng với **Account is locked because user tried to sign in too many times with an incorrect user ID or password.**

#### **Q5:** Failed sign-ins in this tenant appear under multiple result codes. When filtering to **`ResultType 50126`** (invalid username or password), what is the timestamp (UTC) in **CreatedDateTime** of the earliest credential-validation failure?

```json
SigninLogs_CL
| where ResultType == "50126"
| order by CreatedDateTime asc
```

![image.png](image%204.png)

→ `2025-06-29 18:35`

### Attack Pattern Analysis

#### **Q6:** How many unique user accounts in **the Compliant Secure** company were targeted in this password spray attack?

![image.png](image%205.png)

→ `89` 

#### **Q7:** The attack originated from a single country. What is the name of the region where the attack originated?

![image.png](image%206.png)

```json
{"city":"Frankfurt Am Main","state":"Hessen","countryOrRegion":"DE","geoCoordinates":{"latitude":50.11090087890625,"longitude":8.682100296020508}}
```

### Detection & Response

#### **Q8:** Detection in Microsoft Sentinel relies on analytics rules that continuously monitor logs for suspicious patterns. To investigate this attack:

In **Microsoft Sentinel**, navigate to **Content Hub** and install the **Microsoft Entra ID** solution. Once installed, go to **Analytics** > **Rule templates** and you'll see several analytics rules related to password spray attacks. What is the name of the analytics rule that identifies evidence of failures from multiple accounts against Microsoft Entra ID applications?

![image.png](image%207.png)

![image.png](image%208.png)

→ `Password spray attack against Microsoft Entra ID application`

#### **Q9:** Create an analytics rule based on the template from the previous question, but modify it to use the "SigninLogs_CL" custom table and update all column references to match the custom table schema.

In the rule configuration, there's a parameter called **`authenticationThreshold`** that defines how many failed account attempts from a single IP address trigger an alert. Based on the attack patterns observed in this incident, what is the maximum value you should set for **`authenticationThreshold`** to ensure the rule would have detected this specific attack?

```json

let timeRange = 1d;
let lookBack = 14d;
let authenticationWindow = 20m;
let authenticationThreshold = 3;

let isGUID = "[0-9a-z]{8}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{12}";

let failureCodes = dynamic(["50053", "50126", "50055"]);
let successCodes = dynamic([
    "0", "50055", "50057", "50155", "50105",
    "50133", "50005", "50076", "50079", "50173",
    "50158", "50072", "50074", "53003", "53000",
    "53001", "50129"
]);

let aadFunc = (tableName:string) {

    let identityLookup = table(tableName)
    | where TimeGenerated >= ago(lookBack)
    | where not(Identity matches regex isGUID)
    | where isnotempty(UserId)
    | summarize arg_max(TimeGenerated, UserDisplayName, UserPrincipalName) by UserId
    | project
        UserId,
        lu_UserDisplayName = UserDisplayName,
        lu_UserPrincipalName = UserPrincipalName;

    // Collect window threshold breaches
    table(tableName)
    | where TimeGenerated > ago(timeRange)
    | where ResultType in (failureCodes)
    | summarize FailedPrincipalCount = dcount(UserPrincipalName)
        by bin(TimeGenerated, authenticationWindow),
           IPAddress, AppDisplayName
    | where FailedPrincipalCount >= authenticationThreshold
    | summarize WindowThresholdBreaches = count() by IPAddress

    | join kind=inner (

        // Collect failure details
        table(tableName)
        | where TimeGenerated > ago(timeRange)
        | where ResultType in (failureCodes)
        | extend LocationObj = todynamic(LocationDetails)
        | extend FullLocation = strcat(
            LocationObj.countryOrRegion, "|",
            LocationObj.state, "|",
            LocationObj.city
        )
        | summarize
            StartTime = min(TimeGenerated),
            EndTime = max(TimeGenerated),
            PerPrincipalClientApps = make_set(ClientAppUsed, 20),
            PerPrincipalLocations = make_set(FullLocation, 20),
            FailureCount = count()
            by IPAddress,
               AppDisplayName,
               UserPrincipalName,
               UserDisplayName,
               Identity,
               UserId

        // Lookup unresolved identities
        | extend UnresolvedUserId = iff(
            Identity matches regex isGUID,
            UserId,
            ""
        )
        | join kind=leftouter (
            identityLookup
        ) on $left.UnresolvedUserId == $right.UserId

        | extend
            UserDisplayName = iff(
                isempty(lu_UserDisplayName),
                UserDisplayName,
                lu_UserDisplayName
            ),
            UserPrincipalName = iff(
                isempty(lu_UserPrincipalName),
                UserPrincipalName,
                lu_UserPrincipalName
            )

        | summarize
            StartTime = min(StartTime),
            EndTime = max(EndTime),
            UserPrincipalNames = make_set(UserPrincipalName, 20),
            UserDisplayNames = make_set(UserDisplayName, 20),
            ClientAppsUsed = make_set(PerPrincipalClientApps, 20),
            Locations = make_set(PerPrincipalLocations, 20),
            FailureCountByPrincipal = make_list(FailureCount, 20)
            by IPAddress, AppDisplayName

        | extend FailedPrincipalCount = array_length(UserPrincipalNames)

    ) on IPAddress

    | project
        IPAddress,
        StartTime,
        EndTime,
        TargetedApplication = AppDisplayName,
        FailedPrincipalCount,
        UserPrincipalNames,
        UserDisplayNames,
        ClientAppsUsed,
        Locations,
        FailureCountByPrincipal,
        WindowThresholdBreaches

    // Compare success vs failure history
    | join kind=inner (

        table(tableName)
        | where TimeGenerated > ago(timeRange)
        | where ResultType in (successCodes)
            or ResultType in (failureCodes)
        | summarize
            GlobalSuccessPrincipalCount = dcountif(
                UserPrincipalName,
                ResultType in (successCodes)
            ),
            ResultTypeSuccesses = make_set_if(
                ResultType,
                ResultType in (successCodes)
            ),
            GlobalFailPrincipalCount = dcountif(
                UserPrincipalName,
                ResultType in (failureCodes)
            ),
            ResultTypeFailures = make_set_if(
                ResultType,
                ResultType in (failureCodes)
            )
            by IPAddress
        | where GlobalFailPrincipalCount > GlobalSuccessPrincipalCount

    ) on IPAddress

    | extend timestamp = StartTime
};

let aadSignin = aadFunc("SigninLogs_CL");
aadSignin

```

```json
let lockedUsers=
SigninLogs_CL
| where ResultType == "50053"
| distinct UserPrincipalName;
SigninLogs_CL
| where ResultType == "50126"
| where UserPrincipalName in (lockedUsers) 
| summarize count() by UserPrincipalName, IPAddress
```

![image.png](image%209.png)

Mỗi địa chỉ IP đều đăng nhập không quá 2 lần để tránh bị chặn đăng nhập, nên đặt **`authenticationThreshold** = 3`

#### **Q10:** The analytics rule you created to detect the attack patterns by analyzing failed authentication attempts over specific time periods.

Review the KQL query in your analytics rule and locate the parameter that defines the time window for grouping authentication attempts. What is the value (in minutes) set for the authenticationWindow parameter?

Mặc định, `let authenticationWindow = 20m;`

#### **Q11:** After creating and enabling your custom analytics rule using **`SignInLogs`** only, it successfully triggers and generates an incident for the attack that happened.

Navigate to Incidents in Microsoft Sentinel and open the newly created incident. Review the entities section, which shows all IP addresses involved in this attack. List all attacker IP addresses identified in the incident.

![image.png](image%2010.png)

![image.png](image%2011.png)

![image.png](image%2012.png)

→ `3.123.14.162,  3.123.14.126,  3.70.195.178`

#### **Q12:** What is the minimum number of failed attempts from a single IP before Smart Lockout triggers for an unfamiliar location (based on default settings)?

![image.png](image%2013.png)

By default, smart lockout locks an account from sign-in after:

- `10 failed attempts` in Azure Public and Microsoft Azure operated by 21Vianet tenants
- Three failed attempts for Azure US Government tenants

### Investigation and Forensics

#### **Q13: I**nvestigation revealed that despite the widespread attack, only one account was successfully compromised. What is the user principal name of the account that was successfully breached?

```json
SigninLogs_CL
| where ResultType == "0"
| where TimeGenerated > datetime(2025-06-29T18:35:00Z)
```

![image.png](image%2014.png)

![image.png](image%2015.png)

→ `louisa.hartis@compliantsecure.store`

### Mitigation and Controls

#### **Q14:** What Conditional Access policy would have prevented 99% of this password spray attack according to Microsoft's research?

![image.png](image%2016.png)

**→ Block legacy authentication** (Conditional Access Policy).

Chính sách này chặn các yêu cầu đăng nhập sử dụng giao thức xác thực cũ không hỗ trợ MFA, chẳng hạn:

- POP3
- IMAP
- SMTP AUTH
- Exchange ActiveSync (legacy authentication)

Theo nghiên cứu của Microsoft, hơn 99% các cuộc tấn công Password Spraying sử dụng legacy authentication protocols. Vì vậy, chặn các giao thức này có thể ngăn chặn phần lớn các cuộc tấn công dạng này.

#### **Q15:** When implementing Azure AD Password Protection to prevent compromised accounts, what is the maximum number of password entries you can add to the custom banned password list?

![image.png](image%2017.png)

→ `1000`

#### **Q16:** For federated environments, what Windows Server 2019 feature provides similar protection to Azure AD Smart Lockout?

![image.png](image%2018.png)

**→ AD FS Extranet Smart Lockout (ESL).**

Đây là tính năng của **Active Directory Federation Services (AD FS)** trên Windows Server 2019, cung cấp cơ chế bảo vệ tương tự Azure AD Smart Lockout.

Chức năng chính:

- Phân biệt đăng nhập từ familiar locations (địa điểm quen thuộc) và unfamiliar locations (địa điểm lạ).
- Sử dụng ngưỡng khóa riêng cho từng loại địa điểm.
- Chặn các nỗ lực đăng nhập đáng ngờ mà vẫn cho phép người dùng hợp lệ tiếp tục đăng nhập.
- Giảm nguy cơ Brute Force và Password Spraying.

#### **Q17:** Analytics rules in Microsoft Sentinel can trigger automated responses through playbooks when incidents are created. This enables immediate remediation actions without manual intervention.

In your custom analytics rule configuration, navigate to the "Automated response" tab where you can attach playbooks. If you were to create a playbook that revokes all active sessions for compromised users detected by this rule, what Microsoft Graph API method would the playbook use to invalidate all user sessions?

Automated response các cuộc tấn công được phát hiện là yếu tố quan trọng nhằm giảm thiểu thời gian attacker có thể duy trì quyền truy cập và hạn chế thiệt hại tiềm ẩn. Chức năng **`Playbook**` của Microsoft Sentinel, được vận hành bởi Logic Apps, có thể thực hiện các hành động khắc phục ngay lập tức khi phát hiện mối đe dọa.

Phương thức Microsoft Graph API được sử dụng để vô hiệu hóa tất cả các phiên đăng nhập đang hoạt động của một người dùng bị xâm nhập là `revokeSignInSessions`.

Phương thức này đóng vai trò quan trọng trong quá trình ứng phó sự cố vì nó có thể:

- Vô hiệu hóa ngay lập tức tất cả Refresh Token của người dùng.
- Buộc người dùng phải xác thực lại đối với các phiên đăng nhập đang hoạt động.
- Về cơ bản, ngăn attacker tiếp tục lợi dụng các session token còn hiệu lực để truy cập tài khoản.
- Được gọi tự động thông qua chương trình như một phần của quy trình ứng phó sự cố.

Cấu trúc API:

```
POST https://graph.microsoft.com/v1.0/users/{user-id}/revokeSignInSessions
```

Khả năng tự động hóa này giúp chuyển đổi hoạt động phát hiện từ việc chỉ tạo cảnh báo thụ động sang cơ chế phòng thủ chủ động, qua đó rút ngắn đáng kể khoảng thời gian attacker có thể tiếp tục khai thác thông tin đăng nhập đã bị xâm phạm.

→ `revokeSignInSessions`

#### **Q18:** According to NIST guidelines referenced in the mitigation section, what is the recommended minimum password length for modern password policies?

![image.png](image%2019.png)

→ `8`