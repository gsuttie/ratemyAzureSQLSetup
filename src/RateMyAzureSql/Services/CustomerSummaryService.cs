using System.Text;
using RateMyAzureSql.Models;

namespace RateMyAzureSql.Services;

/// <summary>A short, customer-facing summary of what the scan found and what needs improving.</summary>
public sealed class CustomerSummary
{
    public string Headline { get; init; } = string.Empty;
    public string Overview { get; init; } = string.Empty;
    public List<string> Priorities { get; init; } = new();
    public string NextSteps { get; init; } = string.Empty;

    /// <summary>Plain-text version for pasting into an email or document.</summary>
    public string ToText()
    {
        var sb = new StringBuilder();
        sb.AppendLine(Headline);
        sb.AppendLine();
        sb.AppendLine(Overview);
        if (Priorities.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("What needs improving, in priority order:");
            for (var i = 0; i < Priorities.Count; i++) sb.AppendLine($"{i + 1}. {Priorities[i]}");
        }
        sb.AppendLine();
        sb.AppendLine(NextSteps);
        return sb.ToString().TrimEnd();
    }
}

public static class CustomerSummaryService
{
    public static CustomerSummary Build(SqlFlowKind flow, SqlScanResult scan)
    {
        var ratings = scan.Ratings;
        var worst = SqlRatingService.Worst(ratings)!;
        var avg = (int)Math.Round(ratings.Average(r => r.Score));
        var avgSec = (int)Math.Round(ratings.Average(r => r.SecurityScore));
        var avgBak = (int)Math.Round(ratings.Average(r => r.BackupScore));
        var servers = scan.Servers;
        var rated = scan.RatableDatabases.ToList();
        var high = scan.Findings.Count(f => f.Severity == "High");
        var medium = scan.Findings.Count(f => f.Severity == "Medium");
        var product = $"Azure {flow.Label()}";
        var hosts = servers.Count == 1 ? flow.HostLabel() : flow.HostPluralLabel();

        var headline = $"Your {product} estate is rated {worst.Grade} ({worst.GradeLabel}).";

        var overview = new StringBuilder();
        overview.Append($"We scanned {scan.SubscriptionIds.Count} subscription{Plural(scan.SubscriptionIds.Count)} on {scan.CompletedAt:d MMMM yyyy} and rated {ratings.Count} database{Plural(ratings.Count)} across {servers.Count} {hosts}. ");
        if (ratings.Count == 1)
            overview.Append($"'{worst.ServerName}/{worst.TargetName}' scores {worst.Score}/100 ({worst.SecurityScore}/{SqlRatingService.SecurityPts} for security, {worst.BackupScore}/{SqlRatingService.BackupPts} for backups). ");
        else
            overview.Append($"The average score is {avg}/100 ({avgSec}/{SqlRatingService.SecurityPts} for security, {avgBak}/{SqlRatingService.BackupPts} for backups). The overall grade is set by the weakest database, '{worst.ServerName}/{worst.TargetName}', which scores {worst.Score}/100. ");
        if (worst.CapReason is not null)
            overview.Append($"Its grade is capped because {LowerFirst(worst.CapReason.TrimEnd('.'))}. ");
        overview.Append(scan.Findings.Count == 0
            ? "The scan raised no findings."
            : $"The scan raised {scan.Findings.Count} finding{Plural(scan.Findings.Count)}: {high} high, {medium} medium and {scan.Findings.Count - high - medium} informational.");

        // Estate-wide gaps, worded for the customer and ordered by how urgent they are.
        var priorities = new List<string>();
        int openHosts = servers.Count(s => s.OpenToInternet);
        int publicHosts = servers.Count(s => s.PublicNetworkAccess == true && !s.OpenToInternet);
        int noDefender = servers.Count(s => s.DefenderEnabled == false);
        int noEntra = servers.Count(s => !s.HasEntraAdmin);
        int sqlAuthToo = servers.Count(s => s.HasEntraAdmin && s.EntraOnlyAuthentication == false);
        int oldTls = servers.Count(s => !SqlRatingService.TlsIsModern(s.MinimalTlsVersion));
        int noAudit = flow == SqlFlowKind.SqlDatabase ? servers.Count(s => s.AuditingEnabled == false) : 0;
        int shortPitr = rated.Count(d => d.PitrRetentionDays is null || d.PitrRetentionDays < 14);
        int noLtr = rated.Count(d => d.LtrRead && !d.HasLtr);
        int localBackups = rated.Count(d => d.BackupStorageRedundancy.Equals("Local", StringComparison.OrdinalIgnoreCase));
        int noGeo = rated.Count(d => !d.HasGeoReplica);

        if (openHosts > 0) priorities.Add($"{openHosts} {Host(flow, openHosts)} {Is(openHosts)} reachable from the whole internet. Remove the open firewall rule and restrict access to known addresses or private endpoints.");
        if (noDefender > 0) priorities.Add($"{noDefender} {Host(flow, noDefender)} {Has(noDefender)} no Microsoft Defender for SQL, so threats and vulnerabilities go undetected. Enable Defender for SQL with vulnerability assessment.");
        if (noEntra > 0) priorities.Add($"{noEntra} {Host(flow, noEntra)} {Has(noEntra)} no Microsoft Entra admin and {(noEntra == 1 ? "relies" : "rely")} on SQL logins only. Add an Entra admin and move towards Entra-only authentication.");
        else if (sqlAuthToo > 0) priorities.Add($"{sqlAuthToo} {Host(flow, sqlAuthToo)} still {(sqlAuthToo == 1 ? "allows" : "allow")} SQL logins alongside Microsoft Entra. Switch to Entra-only authentication once applications are migrated.");
        if (oldTls > 0) priorities.Add($"{oldTls} {Host(flow, oldTls)} {(oldTls == 1 ? "does" : "do")} not enforce TLS 1.2 or later. Raise the minimum TLS version.");
        if (noAudit > 0) priorities.Add($"{noAudit} {Host(flow, noAudit)} {Has(noAudit)} auditing switched off, so there is no record of who accessed the data. Enable auditing to a storage account or Log Analytics workspace.");
        if (publicHosts > 0) priorities.Add($"{publicHosts} {Host(flow, publicHosts)} {Has(publicHosts)} a public endpoint. Consider private endpoints and disabling public network access.");
        if (shortPitr > 0) priorities.Add($"{shortPitr} database{Plural(shortPitr)} can only be restored to a point in time within the last 7 days or less. Extend point-in-time retention to 14-35 days where the recovery objective needs it.");
        if (noLtr > 0) priorities.Add($"{noLtr} database{Plural(noLtr)} {Has(noLtr)} no long-term retention, so nothing older than the point-in-time window can be recovered. Add weekly, monthly or yearly backups to match compliance and recovery needs.");
        if (localBackups > 0) priorities.Add($"{localBackups} database{Plural(localBackups)} {(localBackups == 1 ? "keeps" : "keep")} backups in locally redundant storage, which would be lost with the region. Move to zone- or geo-redundant backup storage.");
        if (noGeo > 0) priorities.Add($"{noGeo} database{Plural(noGeo)} {Has(noGeo)} no geo-replica or failover group, so a regional outage means downtime until a geo-restore completes. Add a failover group where the business needs regional resilience.");

        var fixFirst = ratings
            .SelectMany(r => r.Improvements.Take(1))
            .GroupBy(i => i.Action)
            .OrderByDescending(g => g.Count())
            .ThenByDescending(g => g.Sum(i => i.PointsGained))
            .FirstOrDefault();

        var next = new StringBuilder();
        if (priorities.Count == 0 && ratings.All(r => r.Improvements.Count == 0))
        {
            next.Append("No improvements are required: every database already meets the security and backup checks. We recommend a periodic rescan to confirm the position holds.");
        }
        else
        {
            if (fixFirst is not null)
                next.Append($"The single change with the widest effect is to {LowerFirst(fixFirst.Key.TrimEnd('.'))}, which is the top improvement for {fixFirst.Count()} database{Plural(fixFirst.Count())}. ");
            next.Append("The findings section lists every gap with its fix, and the backup planner can generate the script for the backup changes. Nothing has been changed by this assessment; all actions are recommendations for review.");
        }

        return new CustomerSummary
        {
            Headline = headline,
            Overview = overview.ToString().Trim(),
            Priorities = priorities,
            NextSteps = next.ToString().Trim(),
        };
    }

    private static string Plural(int n) => n == 1 ? "" : "s";
    private static string Host(SqlFlowKind flow, int n) => n == 1 ? flow.HostLabel() : flow.HostPluralLabel();
    private static string Is(int n) => n == 1 ? "is" : "are";
    private static string Has(int n) => n == 1 ? "has" : "have";
    private static string LowerFirst(string s) => string.IsNullOrEmpty(s) ? s : char.ToLowerInvariant(s[0]) + s[1..];
}
