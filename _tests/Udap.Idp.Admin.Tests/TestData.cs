#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.EntityFramework.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Udap.Server.Storage;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Entities;
using Udap.UI.AspNetIdentity;

namespace Udap.Idp.Admin.Tests;

/// <summary>
/// A small identity provider's worth of made-up rows, dated around <see cref="Now"/>.
/// </summary>
public static class TestData
{
    public static readonly DateTime Now = new(2026, 12, 20, 12, 0, 0, DateTimeKind.Utc);

    public const string AliceId = "1";
    public const string BobId = "9f2c1d7a44e04c0b";
    public const string CarolId = "3";

    public sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(Now);
    }

    public static async Task SeedAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        var udap = scope.ServiceProvider.GetRequiredService<UdapDbContext>();
        var operational = scope.ServiceProvider.GetRequiredService<NpgsqlPersistedGrantDbContext>();
        var identity = scope.ServiceProvider.GetRequiredService<UdapIdentityDbContext>();

        //
        // Communities, anchors, intermediates
        //
        var provider1 = new Community { Name = "udap://Provider1", Enabled = true, Default = true };
        var retired = new Community { Name = "udap://Retired", Enabled = false };
        var empty = new Community { Name = "udap://Empty", Enabled = true };
        udap.Communities.AddRange(provider1, retired, empty);

        var anchor = new Anchor
        {
            Community = provider1,
            Name = "CN=Example Root CA, O=Example",
            Thumbprint = "A1B2C3D4E5F60718293A4B5C6D7E8F9001122334",
            X509Certificate = "not read",
            BeginDate = Now.AddYears(-2),
            EndDate = Now.AddYears(8),
            Enabled = true
        };
        udap.Anchors.AddRange(
            anchor,
            new Anchor
            {
                Community = retired,
                Name = "CN=Old Root CA, O=Example",
                Thumbprint = "0F0E0D0C0B0A09080706050403020100FFEEDDCC",
                X509Certificate = "not read",
                BeginDate = Now.AddYears(-12),
                EndDate = Now.AddDays(-30),
                Enabled = true
            });
        udap.IntermediateCertificates.Add(new Intermediate
        {
            Anchor = anchor,
            Name = "CN=Example Issuing CA, O=Example",
            Thumbprint = "99887766554433221100AABBCCDDEEFF00112233",
            X509Certificate = "not read",
            BeginDate = Now.AddYears(-1),
            EndDate = Now.AddYears(4),
            Enabled = true
        });
        await udap.SaveChangesAsync();

        //
        // Clients: authorization servers registered for Tiered OAuth
        //
        udap.Clients.AddRange(
            new Duende.IdentityServer.EntityFramework.Entities.Client
            {
                ClientId = "c7d1f0e2a9b84c53",
                ClientName = "Example Auth Server",
                Enabled = true,
                Created = Now.AddDays(-40),
                Updated = Now.AddDays(-3),
                LastAccessed = Now.AddHours(-2),
                AllowedGrantTypes = [new ClientGrantType { GrantType = "authorization_code" }],
                AllowedScopes = [new ClientScope { Scope = "udap" }, new ClientScope { Scope = "openid" }, new ClientScope { Scope = "fhirUser" }],
                RedirectUris = [new ClientRedirectUri { RedirectUri = "https://auth.example.com/federation/udap-tiered/signin" }],
                Properties =
                [
                    new ClientProperty { Key = UdapServerConstants.ClientPropertyConstants.CommunityId, Value = provider1.Id.ToString() },
                    new ClientProperty { Key = UdapServerConstants.ClientPropertyConstants.Issuer, Value = "https://auth.example.com" }
                ]
            },
            new Duende.IdentityServer.EntityFramework.Entities.Client
            {
                ClientId = "5e6f7a8b9c0d1e2f",
                ClientName = "Disabled Auth Server",
                Enabled = false,
                Created = Now.AddDays(-400),
                AllowedGrantTypes = [new ClientGrantType { GrantType = "authorization_code" }]
            });
        udap.ClientCertificates.AddRange(
            new ClientCertificate
            {
                ClientId = "c7d1f0e2a9b84c53",
                Subject = "CN=auth.example.com",
                Issuer = "CN=Example Issuing CA, O=Example",
                Thumbprint = "CURRENT0000000000000000000000000000000000000000000000000000000001",
                Certificate = "not read",
                SerialNumber = "01",
                KeyAlgorithm = "ECDSA P-384",
                NotBefore = Now.AddDays(-3),
                NotAfter = Now.AddYears(1),
                CommunityId = provider1.Id,
                IsCurrent = true,
                CreatedUtc = Now.AddDays(-3)
            },
            new ClientCertificate
            {
                ClientId = "c7d1f0e2a9b84c53",
                Subject = "CN=auth.example.com",
                Issuer = "CN=Example Issuing CA, O=Example",
                Thumbprint = "RETIRED00000000000000000000000000000000000000000000000000000000002",
                Certificate = "not read",
                SerialNumber = "02",
                KeyAlgorithm = "RSA 2048",
                NotBefore = Now.AddDays(-400),
                NotAfter = Now.AddDays(-35),
                CommunityId = provider1.Id,
                IsCurrent = false,
                CreatedUtc = Now.AddDays(-40),
                RetiredUtc = Now.AddDays(-3)
            });
        await udap.SaveChangesAsync();

        //
        // Users: one with a password, one who signs in through an external provider, one locked out
        //
        identity.Users.AddRange(
            new IdentityUser
            {
                Id = AliceId,
                UserName = "alice@example.com",
                NormalizedUserName = "ALICE@EXAMPLE.COM",
                Email = "alice@example.com",
                EmailConfirmed = true,
                PasswordHash = "placeholder, never shown"
            },
            new IdentityUser
            {
                Id = BobId,
                UserName = "external-0a1b2c3d",
                NormalizedUserName = "EXTERNAL-0A1B2C3D",
                Email = "bob@example.org"
            },
            new IdentityUser
            {
                Id = CarolId,
                UserName = "carol@example.com",
                NormalizedUserName = "CAROL@EXAMPLE.COM",
                Email = "carol@example.com",
                PasswordHash = "placeholder, never shown",
                LockoutEnabled = true,
                LockoutEnd = new DateTimeOffset(Now.AddMinutes(4)),
                AccessFailedCount = 5
            });
        identity.UserClaims.AddRange(
            new IdentityUserClaim<string> { UserId = AliceId, ClaimType = "name", ClaimValue = "Alice Newman" },
            new IdentityUserClaim<string> { UserId = AliceId, ClaimType = "given_name", ClaimValue = "Alice" },
            new IdentityUserClaim<string> { UserId = AliceId, ClaimType = "family_name", ClaimValue = "Newman" },
            new IdentityUserClaim<string> { UserId = AliceId, ClaimType = "hl7_identifier", ClaimValue = "123e4567-e89b-12d3-a456-426614174000" },
            new IdentityUserClaim<string> { UserId = BobId, ClaimType = "name", ClaimValue = "Bob Smith" });
        identity.UserLogins.Add(new IdentityUserLogin<string>
        {
            UserId = BobId,
            LoginProvider = "ExampleCloud",
            ProviderDisplayName = "Example Cloud",
            ProviderKey = "example-cloud-subject-42"
        });
        await identity.SaveChangesAsync();

        //
        // Sessions, grants, keys
        //
        operational.ServerSideSessions.AddRange(
            new ServerSideSession
            {
                Key = "session-key-1",
                Scheme = "idsrv",
                SubjectId = AliceId,
                SessionId = "A3F1E0D9C8B7A695",
                DisplayName = "Alice Newman",
                Created = Now.AddHours(-3),
                Renewed = Now.AddMinutes(-10),
                Expires = Now.AddHours(9),
                Data = "not read"
            },
            new ServerSideSession
            {
                Key = "session-key-2",
                Scheme = "idsrv",
                SubjectId = BobId,
                SessionId = "0011223344556677",
                DisplayName = "Bob Smith",
                Created = Now.AddDays(-3),
                Renewed = Now.AddDays(-3),
                Expires = Now.AddDays(-2),
                Data = "not read"
            });
        operational.PersistedGrants.AddRange(
            new PersistedGrant
            {
                Key = "grant-key-1",
                Type = "user_consent",
                SubjectId = AliceId,
                ClientId = "c7d1f0e2a9b84c53",
                CreationTime = Now.AddDays(-40),
                Data = "not read"
            },
            new PersistedGrant
            {
                Key = "grant-key-2",
                Type = "authorization_code",
                SubjectId = AliceId,
                ClientId = "c7d1f0e2a9b84c53",
                SessionId = "A3F1E0D9C8B7A695",
                CreationTime = Now.AddHours(-3),
                Expiration = Now.AddHours(-3).AddMinutes(5),
                ConsumedTime = Now.AddHours(-3).AddSeconds(2),
                Data = "not read"
            },
            new PersistedGrant
            {
                Key = "grant-key-3",
                Type = "refresh_token",
                SubjectId = BobId,
                ClientId = "c7d1f0e2a9b84c53",
                CreationTime = Now.AddDays(-45),
                Expiration = Now.AddDays(-15),
                Data = "not read"
            });
        operational.Keys.AddRange(
            new Key
            {
                Id = "6E1A2B3C4D5E6F708192A3B4C5D6E7F8",
                Version = 1,
                Created = Now.AddDays(-20),
                Use = "signing",
                Algorithm = "RS256",
                IsX509Certificate = false,
                DataProtected = true,
                Data = "not read"
            },
            new Key
            {
                Id = "0A9B8C7D6E5F40312233445566778899",
                Version = 1,
                Created = Now.AddDays(-110),
                Use = "signing",
                Algorithm = "RS256",
                IsX509Certificate = false,
                DataProtected = true,
                Data = "not read"
            });
        await operational.SaveChangesAsync();
    }
}
