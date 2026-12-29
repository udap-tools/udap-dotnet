# Udap.UI.AspNetIdentity

![UDAP logo](https://avatars.githubusercontent.com/u/77421324?s=48&v=4)

## 📦 Nuget Package: [Udap.UI.AspNetIdentity](https://www.nuget.org/packages/Udap.UI.AspNetIdentity)

Signs the users of the `Udap.UI` pages in against ASP.NET Core Identity instead of Duende's in-memory
`TestUsers`. Passwords are hashed and users live in your database.

Include this package in a server that already uses `Udap.Server` and `Udap.UI`.

## Use

```csharp
builder.Services.AddUdapUI();

// Instead of .AddTestUsers(...) on the IdentityServer builder.
builder.Services.AddUdapAspNetIdentity(b => b.UseNpgsql(connectionString));
```

`AddUdapAspNetIdentity` registers:

| Service | What it does |
|---|---|
| `UdapIdentityDbContext` | The default ASP.NET Core Identity tables (`AspNetUsers`, `AspNetUserClaims`, `AspNetUserLogins`...). |
| `IUdapUserStore` | Password sign-in, lockout, and external (Tiered OAuth) users, over `UserManager<IdentityUser>`. |
| `IProfileService` | IdentityServer's source of user claims for tokens and the userinfo endpoint. |

The user's Identity id is the `sub` claim. The user's Identity claims are the claims in tokens.

It returns the `IdentityBuilder`, so password rules, token providers and the like chain as usual. Only
Identity's user and password services are added (`AddIdentityCore`): Udap.UI keeps issuing the
IdentityServer session cookie.

### Your own user type or context

```csharp
builder.Services.AddDbContext<MyDbContext>(b => b.UseSqlServer(connectionString));
builder.Services.AddUdapAspNetIdentity<MyUser, MyDbContext>();
```

`MyUser` derives from `IdentityUser`.

## Database

Create the tables with an EF Core migration for `UdapIdentityDbContext` in your own migrations assembly.
The udap-dotnet repository carries one for PostgreSQL and one for SQL Server, with an idempotent script
of each (`migrations/UdapDb.Postgres/Migrations/IdentityDb.sql`,
`migrations/UdapDb.SqlServer/Migrations/IdentityDb.sql`).

## A second step at sign-in

```csharp
builder.Services.AddUdapAspNetIdentity(b => b.UseNpgsql(connectionString))
    .AddUdapAccountSecurity(options =>
    {
        options.Required = true;            // every user with a password must have a second step
        options.Issuer = "My Server";       // the name an authenticator app shows
        options.ExemptSubjects.Add("...");  // shared test accounts
    });
```

Adds an authenticator app (one-time codes, set up from a QR code), passkeys, and recovery codes.

- After a correct password, a user who has a second step is sent to `SecondStepPath`
  (default `/UdapAccount/SecondStep`) and gets a session only once it is given. With `Required`, a user
  who has none is sent to `SetupPath` (default `/UdapAccount/Security`) to set one up first. Between the
  two the user is held in a short-lived cookie (`UdapPendingSignIn`) that is not a session.
- A passkey can also sign a user in on its own, with no password: the device checks the person.
- The session and the ID tokens issued from it say how the user signed in, in `amr` (RFC 8176):
  `pwd` `otp` `mfa` for a password and an authenticator code, `pwd` `mfa` with a recovery code,
  `hwk` or `swk` with `user` and `mfa` for a passkey. An app that needs a strong sign-in checks for `mfa`.
- An authenticator code is accepted once. Wrong codes count toward the account's lockout.
- Users in `ExemptSubjects`, and users who sign in through an identity provider, are never asked and
  cannot set a second step up.

The package holds the logic, in `IUdapAccountSecurityService`; the host supplies the pages. The example
authorization server has a set to copy: `Pages/UdapAccount/SecondStep`, `Pages/UdapAccount/Security`,
the passkey button on `Pages/UdapAccount/Login`, and `wwwroot/js/passkeys.js`.

Passkeys need Identity's version 3 schema. `UdapIdentityDbContext` now has it: apply the
`IdentityPasskeys` migration (in the idempotent scripts named above), which adds `AspNetUserPasskeys`
and gives a few key columns a maximum length. Servers that run more than one instance must share their
ASP.NET Core Data Protection keys. Behind a proxy that does not pass the public address on, list the
server's address in `PasskeyOrigins`.

## Sign-up, email confirmation and password reset

`AddUdapAccounts` lets people create their own account and reset a forgotten password. The pages are yours
(the `Udap.Auth.Server` example has them under `Pages/UdapAccount/Register`, `ConfirmEmail`, `ForgotPassword`
and `ResetPassword`); the rules are in `IUdapAccountService`.

```csharp
builder.Services
    .AddUdapAspNetIdentity(
        db => db.UseNpgsql(connectionString),
        identity => identity.Password.RequiredLength = 12)
    .AddUdapAccounts(options =>
    {
        options.AllowSignUp = true;                          // default false
        options.ServerName = "Example Health";               // the name in the emails
        options.PublicOrigin = "https://login.example.org";  // the start of the links in the emails
    })
    .AddUdapSmtpEmail(builder.Configuration.GetSection("Smtp"))
    .AddUdapAccountSecurity();
```

What it does:

- **The email address is the username.** A new account cannot sign in until the link in the confirmation
  email is opened. `AddUdapAccounts` turns on Identity's `SignIn.RequireConfirmedEmail`, and
  `IUdapUserStore.ValidateCredentialsAsync` then refuses a correct password for an unconfirmed address. Users
  that have no email address are not affected, and seeded test users are stored as confirmed. A user you
  created some other way with an email address and a password must have `EmailConfirmed` set to sign in.
- **It never says whether an address has an account.** Sign-up and "forgot my password" answer the same way
  for every address; what differs is the email that address receives. Emails are sent from a background
  queue, so the time a form takes does not tell either.
- **A password reset does not replace the second step.** A new password alone still does not sign the person
  in when `AddUdapAccountSecurity` is used. Only accounts with a password and a confirmed address get a
  reset link.
- **Limits.** One address is sent at most 3 account emails an hour, and one server instance sends at most 200
  (`MaxEmailsPerAddressPerHour`, `MaxEmailsPerHour`). The counts are kept in memory per instance. Put a rate
  limit or a challenge in front of the pages on a public server.
- **Set `PublicOrigin` on a deployed server.** Without it the links start with the Host of the request that
  asked for the email, which is only safe when the server answers to its own host names and no others.

### Email

Emails go through `IUdapEmailSender`. The default writes the email to the log and sends nothing, which is
what a developer's machine wants: the link is in the log. `AddUdapSmtpEmail` sends through any SMTP service
when its section names a `Host` and a `From` address:

```json
"Smtp": {
  "Host": "smtp.example.net",
  "Port": 587,
  "UserName": "…",
  "Password": "…",
  "From": "no-reply@example.org",
  "FromName": "Example Health"
}
```

Keep the password in a secret store, not in `appsettings.json`. To use a provider's HTTP API instead,
register your own `IUdapEmailSender` after `AddUdapAccounts`.

## Test users

For an example or development server, keep a `TestUser` list and copy it into the database at startup:

```csharp
await app.Services.SeedUdapTestUsersAsync(TestUsers.Users);
```

Users that already exist are left alone, and each user keeps `SubjectId` as its id, so `sub` does not
change when a server moves from `AddTestUsers` to this package. A failure, such as missing tables, is
logged and does not stop the server.
