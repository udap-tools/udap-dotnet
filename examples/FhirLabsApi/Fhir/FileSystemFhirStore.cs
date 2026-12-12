#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;

namespace FhirLabsApi.Fhir;

/// <summary>
/// A small file-system FHIR store for the FhirLabsApi example and its tests.
/// <para>
/// It keeps the on-disk layout of the brianpos DemoFileSystemFhirServer it replaces, so existing
/// data directories keep working: the current version of a resource is <c>{Type}.{id}..xml</c> and
/// each version is <c>{Type}.{id}.{versionId}.xml</c>.
/// </para>
/// It is a demo store: no indexes, search reads every current file of the type.
/// </summary>
public sealed class FileSystemFhirStore
{
    private readonly string _directory;
    private readonly FhirXmlSerializer _xmlSerializer = new();
    private readonly FhirXmlDeserializer _xmlDeserializer = new();
    private readonly Lock _writeLock = new();

    public FileSystemFhirStore(string directory)
    {
        _directory = directory;
        Directory.CreateDirectory(_directory);
    }

    public string RootDirectory => _directory;

    public Resource? Read(string type, string id)
    {
        return Load(CurrentPath(type, id));
    }

    public Resource? VRead(string type, string id, string versionId)
    {
        return Load(VersionPath(type, id, versionId));
    }

    /// <summary>All current resources of a type, in file-name order.</summary>
    public IEnumerable<Resource> All(string type)
    {
        foreach (var file in Directory.EnumerateFiles(_directory, $"{type}.*..xml").Order(StringComparer.Ordinal))
        {
            var resource = Load(file);
            if (resource != null)
            {
                yield return resource;
            }
        }
    }

    /// <summary>Resource types that have at least one current resource on disk.</summary>
    public IReadOnlyCollection<string> StoredTypes()
    {
        return Directory.EnumerateFiles(_directory, "*..xml")
            .Select(f => Path.GetFileName(f).Split('.')[0])
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// Stores a new version. Assigns the id (when missing), meta.versionId and meta.lastUpdated.
    /// Returns true when the resource was created rather than updated.
    /// </summary>
    public bool Save(Resource resource)
    {
        lock (_writeLock)
        {
            resource.Id ??= Guid.NewGuid().ToString("n");
            var previous = Read(resource.TypeName, resource.Id);
            var nextVersion = previous?.Meta?.VersionId is { } v && int.TryParse(v, out var n) ? n + 1 : 1;

            resource.Meta ??= new Meta();
            resource.Meta.VersionId = nextVersion.ToString();
            resource.Meta.LastUpdated = DateTimeOffset.UtcNow;

            var xml = _xmlSerializer.SerializeToString(resource);
            File.WriteAllText(VersionPath(resource.TypeName, resource.Id, resource.Meta.VersionId), xml);
            File.WriteAllText(CurrentPath(resource.TypeName, resource.Id), xml);

            return previous == null;
        }
    }

    /// <summary>Removes the current version and keeps the history files. Returns false when it did not exist.</summary>
    public bool Delete(string type, string id)
    {
        lock (_writeLock)
        {
            var path = CurrentPath(type, id);
            if (!File.Exists(path))
            {
                return false;
            }

            File.Delete(path);
            return true;
        }
    }

    private Resource? Load(string path)
    {
        if (!IsInsideStore(path) || !File.Exists(path))
        {
            return null;
        }

        return _xmlDeserializer.DeserializeResource(File.ReadAllText(path));
    }

    private string CurrentPath(string type, string id) => Path.Combine(_directory, $"{type}.{id}..xml");

    private string VersionPath(string type, string id, string versionId) => Path.Combine(_directory, $"{type}.{id}.{versionId}.xml");

    // Ids and types come from the URL; FhirController validates them, this is a second fence.
    private bool IsInsideStore(string path)
    {
        var full = Path.GetFullPath(path);
        return string.Equals(Path.GetDirectoryName(full), Path.GetFullPath(_directory).TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase);
    }
}
