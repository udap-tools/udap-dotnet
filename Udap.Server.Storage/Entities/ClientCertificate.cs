#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

// ReSharper disable PropertyCanBeMadeInitOnly.Global
namespace Udap.Server.Storage.Entities;

/// <summary>
/// A certificate a registered client has used. One row per certificate, so the rows of a client are its
/// certificate history; the row with <see cref="IsCurrent"/> set is the one it uses now.
/// </summary>
public class ClientCertificate
{
    public int Id { get; set; }

    /// <summary>
    /// The <c>client_id</c> of the client. Not a foreign key: the history outlives the client.
    /// </summary>
    public string ClientId { get; set; } = default!;

    /// <summary>
    /// SHA-256 thumbprint, uppercase hex.
    /// </summary>
    public string Thumbprint { get; set; } = default!;

    /// <summary>
    /// The certificate, PEM encoded.
    /// </summary>
    public string Certificate { get; set; } = default!;

    public string Subject { get; set; } = default!;

    public string Issuer { get; set; } = default!;

    public string SerialNumber { get; set; } = default!;

    /// <summary>
    /// The public key algorithm in readable form, for example "RSA 2048", "ECDSA P-384" or "ML-DSA-87".
    /// </summary>
    public string KeyAlgorithm { get; set; } = default!;

    public DateTime NotBefore { get; set; }

    public DateTime NotAfter { get; set; }

    /// <summary>
    /// The community the client was registered in when it used this certificate.
    /// </summary>
    public int? CommunityId { get; set; }

    /// <summary>
    /// <c>true</c> for the certificate the client uses now. A client has at most one.
    /// </summary>
    public bool IsCurrent { get; set; }

    public DateTime CreatedUtc { get; set; }

    /// <summary>
    /// When a newer certificate replaced this one, or the registration was cancelled.
    /// </summary>
    public DateTime? RetiredUtc { get; set; }
}
