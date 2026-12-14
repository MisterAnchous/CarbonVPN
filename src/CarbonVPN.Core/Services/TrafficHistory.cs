using CarbonVPN.Core.Localization;
using Microsoft.Data.Sqlite;

namespace CarbonVPN.Core.Services;

public sealed record DnsQuery(long Id, long Time, string Domain, string Type, string Source,
    string[] Answers, string Code, long Elapsed, bool Cached);
public sealed record TrafficRow(int Day, string Provider, string App, long Upload, long Download);
internal sealed record CoreTraffic(string Session, TrafficRow[] Rows, long Cursor = 0);
public sealed record TrafficReport(int Today, IReadOnlyList<TrafficRow> Rows, string? Warning);

// Use Windows' inbox SQLite. Persist neither destinations nor executable paths.
// One absolute counter per process session / local day / service / provider.
// A retry, hot reload or overlapping UI read cannot duplicate any traffic.
internal sealed class TrafficHistory(string directory)
{
    private readonly string _file = Path.Combine(directory, "traffic.sqlite");
    private readonly object _gate = new();
    private bool _initialized;
    private static readonly Lazy<bool> Provider = new(() =>
    {
        SQLitePCL.raw.SetProvider(new SQLitePCL.SQLite3Provider_winsqlite3());
        return true;
    });

    internal static int Day(DateTime date) => date.Year * 10000 + date.Month * 100 + date.Day;

    private SqliteConnection Open()
    {
        _ = Provider.Value;
        Directory.CreateDirectory(directory);
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = _file, Pooling = false, DefaultTimeout = 2
        }.ToString());
        try
        {
            db.Open();
            if (!_initialized)
            {
                using var create = db.CreateCommand();
                create.CommandText = """
                    CREATE TABLE IF NOT EXISTS traffic (
                        day INTEGER NOT NULL, provider TEXT NOT NULL, app TEXT NOT NULL,
                        session TEXT NOT NULL, up INTEGER NOT NULL, down INTEGER NOT NULL,
                        PRIMARY KEY(day,provider,app,session)
                    ) WITHOUT ROWID;
                    """;
                create.ExecuteNonQuery();
                _initialized = true;
            }
            return db;
        }
        catch { db.Dispose(); throw; }
    }

    private int _lastPrune;
    internal void Record(CoreTraffic snapshot, DateTime localDay)
    {
        if (!Guid.TryParse(snapshot.Session, out _)) throw new InvalidDataException(AppLocalization.T("insights.invalidSession"));
        int earliest = Day(localDay.AddMonths(-12).AddDays(1));
        lock (_gate)
        {
            if (snapshot.Rows.Length == 0 && _lastPrune == Day(localDay)) return;
            using var db = Open();
            using var tx = db.BeginTransaction();
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            if (_lastPrune != Day(localDay))
            {
                cmd.CommandText = "DELETE FROM traffic WHERE day < $earliest";
                cmd.Parameters.AddWithValue("$earliest", earliest);
                cmd.ExecuteNonQuery();
                cmd.Parameters.Clear();
            }
            cmd.CommandText = """
                INSERT INTO traffic(day,provider,app,session,up,down) VALUES($day,$provider,$app,$session,$up,$down)
                ON CONFLICT(day,provider,app,session) DO UPDATE
                SET up=max(up,excluded.up), down=max(down,excluded.down)
                WHERE excluded.up>up OR excluded.down>down
                """;
            cmd.Parameters.AddWithValue("$session", snapshot.Session);
            var day = cmd.Parameters.Add("$day", SqliteType.Integer);
            var provider = cmd.Parameters.Add("$provider", SqliteType.Text);
            var app = cmd.Parameters.Add("$app", SqliteType.Text);
            var up = cmd.Parameters.Add("$up", SqliteType.Integer);
            var down = cmd.Parameters.Add("$down", SqliteType.Integer);
            cmd.Prepare();
            foreach (var row in snapshot.Rows)
            {
                if (row.Day < earliest || row.Upload < 0 || row.Download < 0 ||
                    !Guid.TryParseExact(row.Provider, "N", out _) || string.IsNullOrEmpty(row.App) ||
                    row.App.Length > 256 || row.App.IndexOfAny(['/', '\\', ':', '\r', '\n']) >= 0) continue;
                day.Value = row.Day;
                provider.Value = row.Provider;
                app.Value = row.App;
                up.Value = row.Upload;
                down.Value = row.Download;
                cmd.ExecuteNonQuery();
            }
            tx.Commit();
            _lastPrune = Day(localDay);
        }
    }

    internal List<TrafficRow> Read(DateTime today, bool year)
    {
        lock (_gate)
        {
            if (!File.Exists(_file)) return [];
            using var db = Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = """
                SELECT day,provider,app,sum(up),sum(down)
                FROM traffic WHERE day BETWEEN $from AND $to
                GROUP BY day,provider,app ORDER BY day
                """;
            cmd.Parameters.AddWithValue("$from", Day(year ? today.AddMonths(-12).AddDays(1) : today.AddDays(-29)));
            cmd.Parameters.AddWithValue("$to", Day(today));
            using var reader = cmd.ExecuteReader();
            List<TrafficRow> rows = [];
            while (reader.Read()) rows.Add(new(reader.GetInt32(0), reader.GetString(1), reader.GetString(2),
                reader.GetInt64(3), reader.GetInt64(4)));
            return rows;
        }
    }

    internal void Clear()
    {
        lock (_gate)
        {
            if (!File.Exists(_file)) return;
            using var db = Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "PRAGMA secure_delete=ON; DELETE FROM traffic; VACUUM;";
            cmd.ExecuteNonQuery();
        }
    }
}
