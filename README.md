# 🔐 FirebaseAuth.NET

A simple, cross-platform **Firebase Authentication** library for MAUI, Blazor, Console, etc. targeting .NET 8, .NET 9, .NET 10, or .NET 11.
Supports **Email + Password** login, **Google and other provider logins**, registration, password reset, token persistence with secure storage abstraction, account deletion (unregister), password change, email change flow, user profile refresh, and granular error mapping.

Current version: 1.10.0

---

## 📦 Install from NuGet

```bash
dotnet add package FirebaseAuth.NET
```

NuGet: https://www.nuget.org/packages/FirebaseAuth.NET

---

## 🧱 Features

✅ Email + Password Authentication  
✅ Provider logins (Google, Apple, Facebook, GitHub, Microsoft) with your own UI and no extra packages  
✅ Registration (optional disable, sends verification email immediately on success)  
✅ Resend Verification Email for existing unverified users  
✅ Password Reset  
✅ Change Password  
✅ Start Email Change Flow (verify & change)  
✅ Refresh User Info (accounts:lookup)  
✅ Auto Token Refresh (a little before expiry; concurrent callers share one refresh)  
✅ One-line DI registration: `services.AddFirebaseAuth<TStorage>(apiKey)`  
✅ Reusable SecureStorage abstraction  
✅ Works in MAUI, Blazor, WPF, ASP.NET, or Console apps targeting .NET 8, .NET 9, .NET 10, or .NET 11  
✅ Account deletion (Unregister)  
✅ Typed errors via `FirebaseAuthException` and `AuthErrorReason`  
✅ Robust Firebase error payload parsing (nested message formats)

---

## 🔎 Error Reasons Overview
`AuthErrorReason` includes (non-exhaustive):
- `InvalidEmailAddress`, `EmailExists`, `EmailNotFound`
- `InvalidPassword`, `WeakPassword`, `InvalidLoginCredentials`
- `UserDisabled`, `TooManyAttempts`
- `InvalidIdToken`, `TokenExpired`
- `MissingRefreshToken`, `InvalidRefreshToken`
- `RequiresRecentLogin`, `OperationNotAllowed`
- `InvalidProviderCredential`, `AccountExistsWithDifferentCredential`

### TokenExpired vs InvalidIdToken vs Refresh Token Errors
- `TokenExpired`: ID token lifetime elapsed; library attempts refresh automatically using stored refresh token. On success you transparently continue.
- `InvalidIdToken`: Provided ID token rejected (revoked / changed context, e.g. after email change). Force re-login.
- `MissingRefreshToken`: Refresh attempted without token (corrupt / cleared state). Force logout + re-login.
- `InvalidRefreshToken`: Token revoked / malformed / deleted user. Force logout + re-login.

---

## ⚙️ Setup in a MAUI App

### 1️⃣ Create a Secure Storage Adapter

`Storage/MauiSecureStorage.cs`
```csharp
using FirebaseAuth.NET.Storage;

namespace MyApp.Storage;

public class MauiSecureStorage : ISecureStorage
{
    public Task SetAsync(string key, string value) => SecureStorage.Default.SetAsync(key, value);
    public Task<string?> GetAsync(string key) => SecureStorage.Default.GetAsync(key);
    public void Remove(string key) => SecureStorage.Default.Remove(key);
}
```

---

### 2️⃣ Register Dependencies

`MauiProgram.cs`
```csharp
using FirebaseAuth.NET.Services;
using MyApp.Storage;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder();

        // Registers MauiSecureStorage as ISecureStorage and IFirebaseAuthService as a singleton.
        builder.Services.AddFirebaseAuth<MauiSecureStorage>(
            "YOUR_FIREBASE_API_KEY", // from Firebase Console
            new FirebaseAuthOptions
            {
                ThrowOnError = true,
                // AllowRegistration = false,                      // optional
                // TokenRefreshSkew = TimeSpan.FromMinutes(5),     // optional, default 1 minute
            });

        return builder.Build();
    }
}
```

`AddFirebaseAuth` lives in the `Microsoft.Extensions.DependencyInjection` namespace, so no extra `using` is needed. Notes:
- If you already registered an `ISecureStorage`, use the non-generic `builder.Services.AddFirebaseAuth("YOUR_FIREBASE_API_KEY", options)`.
- The service is registered as a **singleton** so token refreshes are shared across the app. Keep it a singleton if you register it by hand.
- It uses the registered `ILogger<FirebaseAuthService>` when logging is set up, and a no-op logger otherwise.

<details>
<summary>Manual registration (without the helper)</summary>

```csharp
builder.Services.AddSingleton<ISecureStorage, MauiSecureStorage>();
builder.Services.AddSingleton<IFirebaseAuthService>(sp =>
{
    var logger = sp.GetRequiredService<ILogger<FirebaseAuthService>>();
    var storage = sp.GetRequiredService<ISecureStorage>();
    var http = new HttpClient();
    var options = new FirebaseAuthOptions { ThrowOnError = true };
    return new FirebaseAuthService(http, logger, storage, "YOUR_FIREBASE_API_KEY", options);
});
```
</details>

---

### 3️⃣ Use It Anywhere (Example Page)

```csharp
try
{
    var user = await _auth.LoginAsync("test@example.com", "password123");
    if (user != null)
        await DisplayAlert("Welcome", $"Logged in as {user.Email}", "OK");
    else
        await DisplayAlert("Error", "Login failed.", "OK");
}
catch (FirebaseAuthException ex)
{
    switch (ex.Reason)
    {
        case AuthErrorReason.InvalidEmailAddress:
            await DisplayAlert("Error", "Invalid email address.", "OK");
            break;
        case AuthErrorReason.InvalidPassword:
        case AuthErrorReason.InvalidLoginCredentials:
            await DisplayAlert("Error", "Invalid credentials.", "OK");
            break;
        case AuthErrorReason.MissingRefreshToken:
        case AuthErrorReason.InvalidRefreshToken:
            _auth.Logout();
            await DisplayAlert("Session", "Session expired. Please log in again.", "OK");
            break;
        default:
            await DisplayAlert("Error", ex.Message, "OK");
            break;
    }
}
```

Notes
- Changing password requires signed-in user and may need recent login.
- Email change flow invalidates old tokens; re-login then call `RefreshUserInfoAsync()`.
- For legacy users created before verification-on-register, call `ResendEmailVerificationAsync()`.

### Resend Email Verification (Legacy Unverified Users)
```csharp
var resent = await _auth.ResendEmailVerificationAsync();
Console.WriteLine(resent
    ? "Verification email sent (or email is already verified)."
    : "Failed to resend verification email.");
```

---

### Email Change Flow
1. Call `StartEmailChangeAsync(newEmail)` to send verification link.
2. User confirms link ⇒ Firebase updates email; old ID token may fail.
3. Handle `InvalidIdToken`, `MissingRefreshToken`, `InvalidRefreshToken` by forcing re-login.
4. Call `RefreshUserInfoAsync()` to obtain updated email.

---

### Refresh Token Failure Handling
```csharp
FirebaseUser? current = null;
try
{
    current = await _auth.GetCurrentUserAsync();
}
catch (FirebaseAuthException ex) when (
    ex.Reason == AuthErrorReason.TokenExpired ||
    ex.Reason == AuthErrorReason.InvalidIdToken ||
    ex.Reason == AuthErrorReason.InvalidRefreshToken ||
    ex.Reason == AuthErrorReason.MissingRefreshToken)
{
    _auth.Logout();
}
```
If refresh fails (missing/invalid) require manual login.

---

### 4️⃣ Logout Example
```csharp
_auth.Logout();
```

---

## 🔑 Google and other provider logins

The library shows no UI: you draw the button, and your app opens the browser. Both ways return the same `FirebaseUser` as `LoginAsync`, plus `ProviderId`, `DisplayName`, `PhotoUrl` and `IsNewUser`.

### Browser login (Google, Facebook, GitHub, Microsoft)

```csharp
var user = await _auth.LoginWithProviderAsync(
    "google.com",                                   // or "facebook.com", "github.com", "microsoft.com"
    new Uri("https://YOUR_PROJECT.web.app/auth"),   // the page from step 2
    async (url, _) => (await WebAuthenticator.Default.AuthenticateAsync(
        url, new Uri("myapp://auth"))).CallbackUri);

if (user == null) return; // cancelled (or failed, when ThrowOnError is false)
```

Call it from the UI thread, for example in a button handler. Cancelling returns null, even with `ThrowOnError = true`.

**One-time setup**

1. In the Firebase console, open Authentication > Sign-in method and enable the provider. Google works right away; the others ask for an app ID and secret from the provider. The secret stays in Firebase, never in your app.
2. Deploy the small return page in [`samples/provider-login-page`](https://github.com/szucsim/FirebaseAuth.NET/tree/master/samples/provider-login-page). Providers such as Google do not return straight to an app address like `myapp://` on Android, so this page forwards the result. Set `appCallback` in `public/auth.html` to your app's address, then run:
   ```bash
   firebase deploy --only hosting --project YOUR_PROJECT
   ```
   This replaces the site currently on that project's Firebase Hosting. If you already have one, add `auth.html` to it instead, and copy `cleanUrls` and the `headers` block from the sample `firebase.json`; without `cleanUrls`, `/auth` is not found.
3. Register `https://YOUR_PROJECT.web.app/auth` as a redirect address with the provider. For Google: Google Cloud console > Credentials > the *Web client* created by Firebase > Authorized redirect URIs.
4. Let the app receive `myapp://auth`. This is the standard MAUI [`WebAuthenticator` setup](https://learn.microsoft.com/dotnet/maui/platform-integration/communication/authentication).

   `Platforms/Android/WebAuthenticationCallbackActivity.cs`
   ```csharp
   using Android.App;
   using Android.Content;
   using Android.Content.PM;

   namespace MyApp;

   [Activity(NoHistory = true, LaunchMode = LaunchMode.SingleTop, Exported = true)]
   [IntentFilter(new[] { Intent.ActionView },
       Categories = new[] { Intent.CategoryDefault, Intent.CategoryBrowsable },
       DataScheme = "myapp")]
   public class WebAuthenticationCallbackActivity : WebAuthenticatorCallbackActivity { }
   ```

   `Platforms/Android/AndroidManifest.xml`, inside `<manifest>`
   ```xml
   <queries>
     <intent>
       <action android:name="android.support.customtabs.action.CustomTabsService" />
     </intent>
   </queries>
   ```

   `Platforms/iOS/Info.plist`, inside the main `<dict>`
   ```xml
   <key>CFBundleURLTypes</key>
   <array>
     <dict>
       <key>CFBundleURLName</key>
       <string>myapp</string>
       <key>CFBundleURLSchemes</key>
       <array>
         <string>myapp</string>
       </array>
     </dict>
   </array>
   ```

### Token login (Apple on iOS, or any native SDK)

When the app already has the provider's token, pass it directly. No page is needed.

```csharp
var apple = await AppleSignInAuthenticator.Default.AuthenticateAsync(
    new AppleSignInAuthenticator.Options { IncludeEmailScope = true, IncludeFullNameScope = true });
var user = await _auth.LoginWithProviderAsync(
    ProviderCredential.FromIdToken("apple.com", apple.IdToken));
```

Use `ProviderCredential.FromAccessToken(...)` for providers that issue an access token, such as Facebook and GitHub.

### Good to know
- The first login creates the Firebase account. `AllowRegistration = false` only blocks `RegisterAsync`.
- `AccountExistsWithDifferentCredential`: the email already has an account and the provider has not verified the email. Ask the user to log in the way they did before.
- If a user registered with a password but never verified the email, logging in with Google on the same address can remove that password. The account and its user ID stay the same.
- Apple requires iOS apps that offer Google or similar logins to also offer a privacy-focused option such as Sign in with Apple ([guideline 4.8](https://developer.apple.com/app-store/review/guidelines/), with some exceptions).
- Not supported yet: Apple login in the browser, and linking a provider to an existing account.

---

## 🧪 Full Console App Example
```csharp
using FirebaseAuth.NET.Services;
using FirebaseAuth.NET.Storage;
using Microsoft.Extensions.Logging;

// Minimal secure storage implementation (file-based) for demo
public class FileSecureStorage : ISecureStorage
{
    private readonly string _dir = Path.Combine(AppContext.BaseDirectory, "authstore");
    public FileSecureStorage() => Directory.CreateDirectory(_dir);
    public Task SetAsync(string key, string value)
    {
        File.WriteAllText(Path.Combine(_dir, key), value);
        return Task.CompletedTask;
    }
    public Task<string?> GetAsync(string key)
    {
        var path = Path.Combine(_dir, key);
        return Task.FromResult(File.Exists(path) ? File.ReadAllText(path) : null);
    }
    public void Remove(string key)
    {
        var path = Path.Combine(_dir, key);
        if (File.Exists(path)) File.Delete(path);
    }
}

var loggerFactory = LoggerFactory.Create(b => b.AddConsole());
var logger = loggerFactory.CreateLogger<FirebaseAuthService>();
var http = new HttpClient();
var storage = new FileSecureStorage();
var options = new FirebaseAuthOptions { ThrowOnError = true };
var auth = new FirebaseAuthService(http, logger, storage, "YOUR_FIREBASE_API_KEY", options);

try
{
    // Register (if enabled)
    var registered = await auth.RegisterAsync("user@example.com", "StrongP@ssw0rd!");
    Console.WriteLine($"Registered: {registered?.Email}");
}
catch (FirebaseAuthException ex)
{
    Console.WriteLine($"Registration failed ({ex.Reason}): {ex.Message}");
}

// Login
FirebaseUser? user = null;
try
{
    user = await auth.LoginAsync("user@example.com", "StrongP@ssw0rd!");
    Console.WriteLine($"Logged in: {user?.Email}");
}
catch (FirebaseAuthException ex)
{
    Console.WriteLine($"Login failed ({ex.Reason}): {ex.Message}");
}

// Start email change
var started = await auth.StartEmailChangeAsync("new.email@example.com", canHandleCodeInApp: true);
Console.WriteLine(started ? "Email change verification sent." : "Failed to send email change link.");
Console.WriteLine("(Simulate user clicking verification link in mailbox...)\n");

// Pretend some time passes & tokens may be invalid now
await Task.Delay(TimeSpan.FromSeconds(2));

try
{
    var refreshed = await auth.RefreshUserInfoAsync();
    Console.WriteLine(refreshed != null ? $"Refreshed email: {refreshed.Email}" : "Refresh failed");
}
catch (FirebaseAuthException ex) when (
    ex.Reason == AuthErrorReason.InvalidIdToken ||
    ex.Reason == AuthErrorReason.InvalidRefreshToken ||
    ex.Reason == AuthErrorReason.MissingRefreshToken)
{
    Console.WriteLine($"Session invalid ({ex.Reason}). Re-login required.");
    auth.Logout();
    user = await auth.LoginAsync("new.email@example.com", "StrongP@ssw0rd!");
    Console.WriteLine($"Re-logged in: {user?.Email}");
    var updated = await auth.RefreshUserInfoAsync();
    Console.WriteLine(updated != null ? $"Updated email after reauth: {updated.Email}" : "Refresh user info failed");
}

// Change password
var changedPwd = await auth.ChangePasswordAsync("An0therStr0ngP@ss!");
Console.WriteLine(changedPwd ? "Password changed." : "Password change failed.");

// Unregister
var deleted = await auth.UnregisterAsync();
Console.WriteLine(deleted ? "Account deleted." : "Account deletion failed.");
```

---

## 🧩 Advanced
- Provide custom `ISecureStorage` (KeyChain/Keystore, DPAPI, file, memory for tests).
- Disable registration: `new FirebaseAuthOptions { AllowRegistration = false }`.
- Refresh earlier or later: `new FirebaseAuthOptions { TokenRefreshSkew = TimeSpan.FromMinutes(5) }` (default 1 minute; `TimeSpan.Zero` refreshes only after expiry).
- Fine-tune error strategy: `ThrowOnError = true` to receive typed exceptions instead of null/false.
- Wrap service behind your own auth facade for app-specific logic.

---

## 🌐 Cross-platform notes
- Uses `ILogger` and Polly for transient retry (timeouts, 5xx, 429). Sign-up (`RegisterAsync`) and the final step of a provider login are sent once and never retried, because they can create the account.
- `GetCurrentUserAsync` refreshes the token under a lock: when many calls arrive with an expiring token, only one refresh request is made and the others reuse its result.
- No platform-specific code in core library (pure .NET).
- Works in Blazor WASM (Google endpoints support CORS).

---

## 📘 API Surface
Key methods: `LoginAsync`, `LoginWithProviderAsync`, `RegisterAsync`, `GetCurrentUserAsync`, `SendPasswordResetEmailAsync`, `StartEmailChangeAsync`, `RefreshUserInfoAsync`, `ChangePasswordAsync`, `UnregisterAsync`, `Logout`.

---

## 🧑‍💻 Author
**Imre Szücs** – MIT License

---

## 🌟 Contribute
Issues & PRs welcome: https://github.com/szucsim/FirebaseAuth.NET/issues
