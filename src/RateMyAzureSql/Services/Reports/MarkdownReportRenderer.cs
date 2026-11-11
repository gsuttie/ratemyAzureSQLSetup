using System.Text;

namespace RateMyAzureSql.Services.Reports;

/// <summary>Renders a ReportDoc as Markdown.</summary>
public static class MarkdownReportRenderer
{
    public static string Render(ReportDoc doc)
    {
        var sb = new StringBuilder();
        sb.Append("# ").AppendLine(doc.Title).AppendLine();
        foreach (var block in doc.Blocks)
        {
            switch (block)
            {
                case HeadingBlock h:
                    sb.Append(new string('#', h.Level + 1)).Append(' ').AppendLine(h.Text).AppendLine();
                    break;
                case ParaBlock p:
                    sb.AppendLine(p.Bold ? $"**{p.Text}**" : p.Text).AppendLine();
                    break;
                case NoteBlock n:
                    sb.Append("_").Append(n.Text).AppendLine("_").AppendLine();
                    break;
                case BulletBlock b:
                    foreach (var item in b.Items)
                        sb.Append("- ").AppendLine(item);
                    sb.AppendLine();
                    break;
                case TableBlock t:
                    AppendTable(sb, t);
                    break;
                case GradeBlock g:
                    sb.Append("**").Append(g.Grade).Append(" — ").Append(g.Label).AppendLine("**").AppendLine()
                        .AppendLine(g.Summary).AppendLine();
                    break;
                case LegendBlock:
                    foreach (var (grade, label, description) in SqlRatingService.Legend)
                        sb.Append("- **").Append(grade).Append(" — ").Append(label).Append(":** ").AppendLine(description);
                    sb.AppendLine();
                    break;
            }
        }
        return sb.ToString();
    }

    private static void AppendTable(StringBuilder sb, TableBlock table)
    {
        if (table.Rows.Count == 0)
        {
            sb.AppendLine(table.EmptyText).AppendLine();
            return;
        }

        if (table.Headers is { Length: > 0 })
        {
            AppendRow(sb, table.Headers);
            sb.Append('|').Append(string.Join('|', table.Headers.Select(_ => " --- "))).AppendLine("|");
        }
        foreach (var row in table.Rows)
            AppendRow(sb, row);
        sb.AppendLine();
    }

    private static void AppendRow(StringBuilder sb, IEnumerable<string> values) =>
        sb.Append("| ").Append(string.Join(" | ", values.Select(Cell))).AppendLine(" |");

    private static string Cell(string value) =>
        value.Replace("\\", "\\\\").Replace("|", "\\|").Replace("\r\n", "<br/>").Replace("\n", "<br/>").Replace("\r", "<br/>");
}
