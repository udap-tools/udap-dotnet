#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace Udap.AppHost;

/// <summary>
/// Moves a persistent Postgres container's data to a new major version on the first start after the image tag
/// changes, so nobody has to dump and restore by hand.
/// </summary>
/// <remarks>
/// <para>
/// A Postgres major version cannot open the data files of another, and the postgres 18 image also keeps its data
/// at a new path. So each major version gets its own volume, named for it: <c>udap-postgres-data-18</c>. The
/// volume name in configuration is the target; its base (the name without the trailing <c>-18</c>) finds the
/// volumes earlier versions used, <c>udap-postgres-data</c> or <c>udap-postgres-data-17</c>.
/// </para>
/// <para>
/// When the target volume does not exist yet and an earlier one holds data, this stops the container, starts the
/// old major version on the old volume and the new one on a new target volume, pipes <c>pg_dumpall</c> from one to
/// <c>psql</c> on the other, runs <c>ANALYZE</c>, and removes both temporary containers. Aspire then starts the
/// container on the new volume. The old volume is never written to: it stays as the backup, and pointing the
/// configuration back at it, with its old image tag, rolls back. If anything fails, the target volume is removed and
/// the AppHost stops with the log, so the next start tries again.
/// </para>
/// <para>
/// It also stops the AppHost, with what to do, when the volume or the existing container belongs to a different
/// major version, instead of letting Postgres fail to start or Aspire recreate a container other projects use.
/// </para>
/// <para>
/// It uses only the docker (or podman) command line and the official multi-architecture images, so it works the
/// same on Windows, macOS and Linux. Call it after <c>WithImageTag</c>, <c>WithContainerName</c> and
/// <c>WithDataVolume</c>.
/// </para>
/// </remarks>
internal static partial class PostgresMajorUpgrade
{
    private const string SuperUser = "postgres";
    private static readonly TimeSpan ReadyTimeout = TimeSpan.FromMinutes(2);

    public static IResourceBuilder<PostgresServerResource> WithMajorVersionUpgrade(this IResourceBuilder<PostgresServerResource> postgres)
    {
        // Publishing a manifest starts nothing, so there is no data to move.
        if (postgres.ApplicationBuilder.ExecutionContext.IsPublishMode)
        {
            return postgres;
        }

        var resource = postgres.Resource;
        var image = resource.Annotations.OfType<ContainerImageAnnotation>().LastOrDefault();
        var volume = resource.Annotations.OfType<ContainerMountAnnotation>()
            .LastOrDefault(m => m.Type == ContainerMountType.Volume && m.Target.StartsWith("/var/lib/postgresql", StringComparison.Ordinal))
            ?.Source;
        var containerName = resource.Annotations.OfType<ContainerNameAnnotation>().LastOrDefault()?.Name;

        if (image is null || volume is null || Major(image.Tag) is not { } major)
        {
            // No data volume, or a tag such as "latest" that names no major version: nothing to check.
            return postgres;
        }

        var imageName = image.Registry is { Length: > 0 } registry ? $"{registry}/{image.Image}" : image.Image;
        var upgrade = new Upgrade(Runtime(), imageName, image.Tag!, major, volume, containerName);

        try
        {
            upgrade.Run();
        }
        catch (UpgradeException ex)
        {
            // Raised before any data moved: a volume could not be inspected.
            Stop(ex.Message, "Nothing was changed. Check that the container runtime can pull the image, then start again.");
        }
        catch (Win32Exception)
        {
            // No container runtime on the PATH; Aspire reports that itself.
        }
        catch (TimeoutException ex)
        {
            // The runtime stopped answering before any data moved. Aspire reports a runtime that is not healthy.
            Console.Error.WriteLine($"[postgres] Skipped the Postgres version check: {ex.Message}");
        }

        return postgres;
    }

    private sealed class Upgrade(string runtime, string imageName, string tag, int major, string target, string? containerName)
    {
        public void Run()
        {
            if (!Succeeds("version", "--format", "{{.Server.Version}}"))
            {
                // The runtime is installed but not running; Aspire reports that itself.
                return;
            }

            CheckContainer();

            if (VolumeExists(target))
            {
                var existing = DataVersion(target);
                if (existing is not null && existing != major)
                {
                    Stop(
                        $"Volume {target} holds Postgres {existing} data, and this AppHost runs postgres:{tag}.",
                        $"Give each major version its own volume: set Postgres:DataVolume to {Base(target)}-{major}. " +
                        $"The next start copies {target} into it.");
                }

                return;
            }

            var source = FindSource();
            if (source is null)
            {
                // A first run: Aspire creates the volume and the seeders fill it.
                return;
            }

            Migrate(source.Value.Volume, source.Value.Major);
        }

        // An existing container on a newer major version belongs to an AppHost that has already upgraded; starting
        // this one would recreate it on the old version under that AppHost.
        private void CheckContainer()
        {
            if (containerName is null)
            {
                return;
            }

            var (exit, output, _) = Exec(TimeSpan.FromSeconds(20), "inspect", containerName, "--format", "{{.Config.Image}}");
            if (exit != 0)
            {
                return;
            }

            var running = output.Trim();
            var colon = running.LastIndexOf(':');
            if (colon > running.LastIndexOf('/') && Major(running[(colon + 1)..]) is { } runningMajor && runningMajor > major)
            {
                Stop(
                    $"Container {containerName} runs {running}, and this AppHost runs postgres:{tag}.",
                    "Starting would recreate it on the older version. Pull this repo's latest changes, " +
                    $"or set Postgres:ImageTag to the tag the container uses, then start again.");
            }
        }

        // The newest earlier-version volume with the same base name that holds data.
        private (string Volume, int Major)? FindSource()
        {
            var baseName = Base(target);
            var pattern = new Regex($"^{Regex.Escape(baseName)}(-\\d+)?$");
            var (exit, output, _) = Exec(TimeSpan.FromSeconds(30), "volume", "ls", "--format", "{{.Name}}");
            if (exit != 0)
            {
                return null;
            }

            return output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(name => name != target && pattern.IsMatch(name))
                .Select(name => (Volume: name, Major: DataVersion(name)))
                .Where(v => v.Major is { } m && m < major)
                .Select(v => (v.Volume, Major: v.Major!.Value))
                .OrderByDescending(v => v.Major)
                .Cast<(string Volume, int Major)?>()
                .FirstOrDefault();
        }

        private void Migrate(string source, int sourceMajor)
        {
            var from = $"{containerName ?? target}-upgrade-from-{sourceMajor}";
            var to = $"{containerName ?? target}-upgrade-to-{major}";
            var log = Path.Combine(Path.GetTempPath(), $"{target}-upgrade.log");
            var logText = new StringBuilder();

            Console.WriteLine($"[postgres] Moving the data on {source} (Postgres {sourceMajor}) to a new volume {target} (Postgres {major}).");
            Console.WriteLine($"[postgres] {source} is left as it is, as the backup. This runs once and takes a minute or two.");

            try
            {
                if (containerName is not null)
                {
                    // Nothing may write to the old volume while it is copied. Aspire recreates the container afterwards.
                    Exec(TimeSpan.FromMinutes(1), "stop", containerName);
                }

                Exec(TimeSpan.FromMinutes(1), "rm", "-f", from, to);

                StartServer(from, $"{imageName}:{sourceMajor}", source, DataPath(sourceMajor), logText);
                StartServer(to, $"{imageName}:{tag}", target, DataPath(major), logText);
                WaitReady(from, logText);
                WaitReady(to, logText);

                Copy(from, to, logText);

                Console.WriteLine("[postgres] Updating the planner statistics.");
                var (analyzeExit, _, analyzeError) = Exec(TimeSpan.FromMinutes(10), "exec", to, "vacuumdb", "-U", SuperUser, "--all", "--analyze-only", "--quiet");
                logText.AppendLine(analyzeError);
                if (analyzeExit != 0)
                {
                    throw new UpgradeException("vacuumdb --analyze-only failed.");
                }

                // A clean shutdown, so the new volume is consistent before Aspire starts on it.
                Exec(TimeSpan.FromMinutes(2), "stop", "-t", "60", to);
                Exec(TimeSpan.FromMinutes(1), "rm", "-f", from, to);
                File.WriteAllText(log, logText.ToString());

                Console.WriteLine($"[postgres] Done. The data is on {target}. Once you no longer need the backup: docker volume rm {source}");
            }
            catch (Exception ex) when (ex is UpgradeException or TimeoutException)
            {
                Exec(TimeSpan.FromMinutes(1), "rm", "-f", from, to);
                Exec(TimeSpan.FromMinutes(1), "volume", "rm", "-f", target);
                File.WriteAllText(log, logText.ToString());

                Stop(
                    $"Moving {source} to Postgres {major} failed: {ex.Message.TrimEnd('.')}. The log is {log}.",
                    $"{source} is unchanged. Start again to retry. To start with an empty database instead, which the " +
                    $"seeders fill, run `{runtime} volume create {target}` first.");
            }
        }

        private void StartServer(string name, string fullImage, string volume, string dataPath, StringBuilder log)
        {
            // The password only lets the new server initialise: the dump brings the roles and their password hashes
            // across, and the container's own password parameter is the old server's, which the dump keeps.
            //
            // Aspire initialises its volumes with password authentication on the local socket too (the initdb
            // arguments below), so pg_dumpall, psql and vacuumdb, which run inside these containers without a
            // password, could not log in. Each temporary server therefore reads a pg_hba.conf in the container's /tmp
            // that trusts connections from inside the container; nothing publishes a port, and the volume's own
            // pg_hba.conf is neither used nor changed. The new volume is initialised as Aspire would, so Aspire's
            // server on it asks for passwords as before.
            const string hba = "/tmp/pg_hba_upgrade.conf";
            var (exit, _, error) = Exec(TimeSpan.FromMinutes(10),
                "run", "-d", "--name", name,
                "-e", $"POSTGRES_PASSWORD={Guid.NewGuid():N}",
                "-e", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
                "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=scram-sha-256",
                "-v", $"{volume}:{dataPath}",
                "--entrypoint", "sh",
                fullImage,
                "-c", $"printf 'local all all trust\\nhost all all 127.0.0.1/32 trust\\n' > {hba} && chmod 644 {hba} && " +
                      $"exec docker-entrypoint.sh postgres -c hba_file={hba}");
            log.AppendLine($"$ {runtime} run {name} {fullImage} ({volume}:{dataPath})").AppendLine(error);
            if (exit != 0)
            {
                throw new UpgradeException($"Could not start {fullImage}.");
            }
        }

        // pg_isready over TCP: while the image initialises a new data folder, its temporary server listens only on
        // the socket, so TCP answers only once the real server is up.
        private void WaitReady(string name, StringBuilder log)
        {
            var deadline = DateTime.UtcNow + ReadyTimeout;
            while (DateTime.UtcNow < deadline)
            {
                if (Succeeds("exec", name, "pg_isready", "-h", "127.0.0.1", "-U", SuperUser, "-q"))
                {
                    return;
                }

                if (Exec(TimeSpan.FromSeconds(20), "inspect", name, "--format", "{{.State.Running}}").Output.Trim() != "true")
                {
                    throw new UpgradeException($"{name} stopped: {ContainerLog(name, log)}");
                }

                Thread.Sleep(TimeSpan.FromSeconds(1));
            }

            throw new UpgradeException($"{name} did not become ready within {ReadyTimeout.TotalMinutes:0} minutes: {ContainerLog(name, log)}");
        }

        // Adds the container's own log to the upgrade log, and returns its last error line.
        private string ContainerLog(string name, StringBuilder log)
        {
            var (_, output, error) = Exec(TimeSpan.FromSeconds(30), "logs", "--tail", "50", name);
            log.AppendLine($"$ {runtime} logs {name}").AppendLine(output).AppendLine(error);
            return (output + "\n" + error).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .LastOrDefault(l => l.Contains("FATAL", StringComparison.Ordinal) || l.Contains("ERROR", StringComparison.Ordinal))
                ?? "see the log.";
        }

        private void Copy(string from, string to, StringBuilder log)
        {
            Console.WriteLine("[postgres] Copying every database, role and setting (pg_dumpall into psql).");

            using var dump = Start("exec", from, "pg_dumpall", "-U", SuperUser);
            using var restore = Start("exec", "-i", to, "psql", "-U", SuperUser, "-d", "postgres", "-X", "-q");
            dump.StandardInput.Close();

            var dumpError = dump.StandardError.ReadToEndAsync();
            var restoreError = restore.StandardError.ReadToEndAsync();
            _ = restore.StandardOutput.ReadToEndAsync();

            var copy = Task.Run(async () =>
            {
                await dump.StandardOutput.BaseStream.CopyToAsync(restore.StandardInput.BaseStream);
                restore.StandardInput.Close();
            });

            if (!copy.Wait(TimeSpan.FromMinutes(30)) || !dump.WaitForExit(TimeSpan.FromMinutes(1)) || !restore.WaitForExit(TimeSpan.FromMinutes(5)))
            {
                dump.Kill(entireProcessTree: true);
                restore.Kill(entireProcessTree: true);
                throw new UpgradeException("The copy did not finish within 30 minutes.");
            }

            log.AppendLine("$ pg_dumpall | psql").AppendLine(dumpError.Result).AppendLine(restoreError.Result);

            // psql carries on past errors. The only one expected is the superuser, which the new server already has.
            var errors = restoreError.Result.Split('\n')
                .Where(line => line.Contains("ERROR:", StringComparison.Ordinal))
                .Where(line => !line.Contains($"role \"{SuperUser}\" already exists", StringComparison.Ordinal))
                .ToList();

            if (dump.ExitCode != 0 || restore.ExitCode != 0 || errors.Count > 0)
            {
                throw new UpgradeException(errors.Count > 0
                    ? $"psql reported {errors.Count} error(s), the first: {errors[0].Trim()}"
                    : $"pg_dumpall exited {dump.ExitCode}, psql exited {restore.ExitCode}.");
            }
        }

        private bool VolumeExists(string name) => Succeeds("volume", "inspect", name);

        // The major version of the data on a volume: PG_VERSION at its root (17 and earlier) or under
        // <major>/docker (18 and later). Null for a volume without Postgres data. Throws when the volume can't be
        // read (the image can't be pulled, say), so data is never mistaken for missing and left behind.
        private int? DataVersion(string volume)
        {
            var (exit, output, error) = Exec(TimeSpan.FromMinutes(10),
                "run", "--rm", "--entrypoint", "sh", "-v", $"{volume}:/v:ro", $"{imageName}:{tag}",
                "-c", "cat /v/PG_VERSION 2>/dev/null || cat /v/*/docker/PG_VERSION 2>/dev/null || echo none");
            if (exit != 0)
            {
                throw new UpgradeException(
                    $"Could not read volume {volume} with {imageName}:{tag}: {FirstError(error)}");
            }

            return int.TryParse(output.Trim().Split('\n')[0], out var version) ? version : null;
        }

        private bool Succeeds(params string[] args) => Exec(TimeSpan.FromSeconds(20), args).Exit == 0;

        private (int Exit, string Output, string Error) Exec(TimeSpan timeout, params string[] args)
        {
            using var process = Start(args);
            process.StandardInput.Close();
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeout))
            {
                process.Kill(entireProcessTree: true);
                throw new TimeoutException($"{runtime} {string.Join(' ', args.Take(2))} did not finish within {timeout}.");
            }

            return (process.ExitCode, output.Result, error.Result);
        }

        private Process Start(params string[] args)
        {
            var start = new ProcessStartInfo(runtime)
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (var arg in args)
            {
                start.ArgumentList.Add(arg);
            }

            return Process.Start(start) ?? throw new Win32Exception($"Could not start {runtime}.");
        }
    }

    // Where the image keeps its data: Aspire mounts the same paths (PostgresBuilderExtensions.WithDataVolume).
    private static string DataPath(int major) => major >= 18 ? "/var/lib/postgresql" : "/var/lib/postgresql/data";

    // "18.7", "18", "18-alpine", "18.7-bookworm" → 18; "latest" → null.
    private static int? Major(string? tag) =>
        tag is not null && LeadingNumber().Match(tag) is { Success: true } match ? int.Parse(match.Value) : null;

    // udap-postgres-data-18 → udap-postgres-data.
    private static string Base(string volume) => TrailingMajor().Replace(volume, string.Empty);

    // The runtime's own error line ("docker: Error response from daemon: …"), not its usage hint.
    private static string FirstError(string error)
    {
        var lines = error.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return lines.FirstOrDefault(l => l.Contains("error", StringComparison.OrdinalIgnoreCase)) ?? lines.LastOrDefault() ?? "no output";
    }

    // Aspire honours ASPIRE_CONTAINER_RUNTIME (docker or podman); use the same one.
    private static string Runtime() =>
        Environment.GetEnvironmentVariable("ASPIRE_CONTAINER_RUNTIME") is { Length: > 0 } runtime ? runtime : "docker";

    private static void Stop(string problem, string fix)
    {
        Console.Error.WriteLine(
            $"""

            [postgres] {problem}
            [postgres] {fix}

            """);
        Environment.Exit(1);
    }

    [GeneratedRegex("^\\d+")]
    private static partial Regex LeadingNumber();

    [GeneratedRegex("-\\d+$")]
    private static partial Regex TrailingMajor();

    private sealed class UpgradeException(string message) : Exception(message);
}
