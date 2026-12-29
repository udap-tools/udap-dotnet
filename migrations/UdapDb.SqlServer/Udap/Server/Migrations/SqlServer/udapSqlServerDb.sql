IF OBJECT_ID(N'[__EFMigrationsHistory]') IS NULL
BEGIN
    CREATE TABLE [__EFMigrationsHistory] (
        [MigrationId] nvarchar(150) NOT NULL,
        [ProductVersion] nvarchar(32) NOT NULL,
        CONSTRAINT [PK___EFMigrationsHistory] PRIMARY KEY ([MigrationId])
    );
END;
GO

BEGIN TRANSACTION;
CREATE TABLE [DataProtectionKeys] (
    [Id] int NOT NULL IDENTITY,
    [FriendlyName] nvarchar(max) NULL,
    [Xml] nvarchar(max) NULL,
    CONSTRAINT [PK_DataProtectionKeys] PRIMARY KEY ([Id])
);

CREATE TABLE [TieredClients] (
    [Id] int NOT NULL IDENTITY,
    [ClientName] nvarchar(max) NOT NULL,
    [ClientId] nvarchar(max) NOT NULL,
    [IdPBaseUrl] nvarchar(max) NOT NULL,
    [RedirectUri] nvarchar(max) NOT NULL,
    [ClientUriSan] nvarchar(max) NOT NULL,
    [CommunityId] int NOT NULL,
    [Enabled] bit NOT NULL,
    [TokenEndpoint] nvarchar(max) NOT NULL,
    CONSTRAINT [PK_TieredClients] PRIMARY KEY ([Id])
);

CREATE TABLE [UdapCommunities] (
    [Id] int NOT NULL IDENTITY,
    [Name] nvarchar(200) NOT NULL,
    [Enabled] bit NOT NULL,
    [Default] bit NOT NULL,
    CONSTRAINT [PK_UdapCommunities] PRIMARY KEY ([Id])
);

CREATE TABLE [UdapAnchors] (
    [Id] int NOT NULL IDENTITY,
    [Enabled] bit NOT NULL,
    [Name] nvarchar(max) NOT NULL,
    [X509Certificate] nvarchar(max) NOT NULL,
    [Thumbprint] nvarchar(max) NOT NULL,
    [BeginDate] datetime2 NOT NULL,
    [EndDate] datetime2 NOT NULL,
    [CommunityId] int NOT NULL,
    CONSTRAINT [PK_UdapAnchors] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_Anchor_Communities] FOREIGN KEY ([CommunityId]) REFERENCES [UdapCommunities] ([Id]) ON DELETE CASCADE
);

CREATE TABLE [UdapCertifications] (
    [Id] int NOT NULL IDENTITY,
    [Name] nvarchar(200) NOT NULL,
    [CommunityId] int NULL,
    CONSTRAINT [PK_UdapCertifications] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_UdapCertifications_UdapCommunities_CommunityId] FOREIGN KEY ([CommunityId]) REFERENCES [UdapCommunities] ([Id])
);

CREATE TABLE [UdapIntermediateCertificates] (
    [Id] int NOT NULL IDENTITY,
    [AnchorId] int NOT NULL,
    [Enabled] bit NOT NULL,
    [Name] nvarchar(max) NOT NULL,
    [X509Certificate] nvarchar(max) NOT NULL,
    [Thumbprint] nvarchar(max) NOT NULL,
    [BeginDate] datetime2 NOT NULL,
    [EndDate] datetime2 NOT NULL,
    CONSTRAINT [PK_UdapIntermediateCertificates] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_IntermediateCertificate_Anchor] FOREIGN KEY ([AnchorId]) REFERENCES [UdapAnchors] ([Id]) ON DELETE CASCADE
);

CREATE TABLE [UdapAnchorCertification] (
    [AnchorId] int NOT NULL,
    [CertificationId] int NOT NULL,
    CONSTRAINT [PK_UdapAnchorCertification] PRIMARY KEY ([AnchorId], [CertificationId]),
    CONSTRAINT [FK_AnchorCertification_Anchor] FOREIGN KEY ([AnchorId]) REFERENCES [UdapAnchors] ([Id]) ON DELETE CASCADE,
    CONSTRAINT [FK_AnchorCertification_Certification] FOREIGN KEY ([CertificationId]) REFERENCES [UdapCertifications] ([Id]) ON DELETE CASCADE
);

CREATE TABLE [UdapCommunityCertification] (
    [CommunityId] int NOT NULL,
    [CertificationId] int NOT NULL,
    CONSTRAINT [PK_UdapCommunityCertification] PRIMARY KEY ([CommunityId], [CertificationId]),
    CONSTRAINT [FK_CommunityCertification_Certification] FOREIGN KEY ([CertificationId]) REFERENCES [UdapCertifications] ([Id]) ON DELETE CASCADE,
    CONSTRAINT [FK_CommunityCertification_Community] FOREIGN KEY ([CommunityId]) REFERENCES [UdapCommunities] ([Id])
);

CREATE INDEX [IX_UdapAnchorCertification_CertificationId] ON [UdapAnchorCertification] ([CertificationId]);

CREATE INDEX [IX_UdapAnchors_CommunityId] ON [UdapAnchors] ([CommunityId]);

CREATE INDEX [IX_UdapCertifications_CommunityId] ON [UdapCertifications] ([CommunityId]);

CREATE INDEX [IX_UdapCommunityCertification_CertificationId] ON [UdapCommunityCertification] ([CertificationId]);

CREATE INDEX [IX_UdapIntermediateCertificates_AnchorId] ON [UdapIntermediateCertificates] ([AnchorId]);

INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
VALUES (N'20231019222837_InitialSqlServerUdap', N'10.0.16');

COMMIT;
GO

BEGIN TRANSACTION;
CREATE TABLE [UdapClientCertificates] (
    [Id] int NOT NULL IDENTITY,
    [ClientId] nvarchar(200) NOT NULL,
    [Thumbprint] nvarchar(64) NOT NULL,
    [Certificate] nvarchar(max) NOT NULL,
    [Subject] nvarchar(max) NOT NULL,
    [Issuer] nvarchar(max) NOT NULL,
    [SerialNumber] nvarchar(100) NOT NULL,
    [KeyAlgorithm] nvarchar(100) NOT NULL,
    [NotBefore] datetime2 NOT NULL,
    [NotAfter] datetime2 NOT NULL,
    [CommunityId] int NULL,
    [IsCurrent] bit NOT NULL,
    [CreatedUtc] datetime2 NOT NULL,
    [RetiredUtc] datetime2 NULL,
    CONSTRAINT [PK_UdapClientCertificates] PRIMARY KEY ([Id])
);

CREATE UNIQUE INDEX [IX_UdapClientCertificates_ClientId_Thumbprint] ON [UdapClientCertificates] ([ClientId], [Thumbprint]);

INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
VALUES (N'20261217001652_UdapDb_ClientCertificates', N'10.0.16');

COMMIT;
GO

BEGIN TRANSACTION;
CREATE TABLE [UdapUserIdTokenIssuers] (
    [Id] int NOT NULL IDENTITY,
    [Issuer] nvarchar(400) NOT NULL,
    [Name] nvarchar(200) NULL,
    [JwksUri] nvarchar(2000) NULL,
    [Audiences] nvarchar(4000) NULL,
    [Enabled] bit NOT NULL,
    CONSTRAINT [PK_UdapUserIdTokenIssuers] PRIMARY KEY ([Id])
);

CREATE UNIQUE INDEX [IX_UdapUserIdTokenIssuers_Issuer] ON [UdapUserIdTokenIssuers] ([Issuer]);

INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
VALUES (N'20261218050905_UdapDb_UserIdTokenIssuers', N'10.0.16');

COMMIT;
GO

BEGIN TRANSACTION;
ALTER TABLE [UdapUserIdTokenIssuers] ADD [AuthenticationContextClasses] nvarchar(4000) NULL;

INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
VALUES (N'20261221214515_UdapDb_UserIdTokenIssuerAcr', N'10.0.16');

COMMIT;
GO

