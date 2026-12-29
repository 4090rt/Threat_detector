using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal
{
    public class InsertVirusTotalRequestURL
    {
        private readonly ILogger<InsertVirusTotalRequestURL> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertvirustotalurl";

        public InsertVirusTotalRequestURL(ILogger<InsertVirusTotalRequestURL> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedVirusTotalUrlData parsedVirusTotalUrlData, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                if (parsedVirusTotalUrlData == null)
                    return 0;

                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection, sQLiteTransaction))
                {
                    commandsql.Parameters.AddWithValue("@UrlId", parsedVirusTotalUrlData.UrlId);
                    commandsql.Parameters.AddWithValue("@UrlType", parsedVirusTotalUrlData.UrlType);
                    commandsql.Parameters.AddWithValue("@Url", parsedVirusTotalUrlData.Url);
                    commandsql.Parameters.AddWithValue("@LastFinalUrl", parsedVirusTotalUrlData.LastFinalUrl);
                    commandsql.Parameters.AddWithValue("@Reputation", parsedVirusTotalUrlData.Reputation);
                    commandsql.Parameters.AddWithValue("@Tld", parsedVirusTotalUrlData.Tld);
                    commandsql.Parameters.AddWithValue("@WebCategory", parsedVirusTotalUrlData.WebCategory);
                    commandsql.Parameters.AddWithValue("@Title", parsedVirusTotalUrlData.Title);
                    commandsql.Parameters.AddWithValue("@UserAgent", parsedVirusTotalUrlData.UserAgent);
                    commandsql.Parameters.AddWithValue("@ProxyCountry", parsedVirusTotalUrlData.ProxyCountry);
                    commandsql.Parameters.AddWithValue("@CreationDate", parsedVirusTotalUrlData.CreationDate);
                    commandsql.Parameters.AddWithValue("@FirstSubmissionDate", parsedVirusTotalUrlData.FirstSubmissionDate);
                    commandsql.Parameters.AddWithValue("@LastSubmissionDate", parsedVirusTotalUrlData.LastSubmissionDate);
                    commandsql.Parameters.AddWithValue("@TimesSubmitted", parsedVirusTotalUrlData.TimesSubmitted);
                    commandsql.Parameters.AddWithValue("@LastAnalysisDate", parsedVirusTotalUrlData.LastAnalysisDate);
                    commandsql.Parameters.AddWithValue("@LastModificationDate", parsedVirusTotalUrlData.LastModificationDate);
                    commandsql.Parameters.AddWithValue("@LastHttpResponseCode", parsedVirusTotalUrlData.LastHttpResponseCode);
                    commandsql.Parameters.AddWithValue("@LastHttpResponseContentLength", parsedVirusTotalUrlData.LastHttpResponseContentLength);
                    commandsql.Parameters.AddWithValue("@LastHttpResponseContentSha256", parsedVirusTotalUrlData.LastHttpResponseContentSha256);
                    commandsql.Parameters.AddWithValue("@Whois", parsedVirusTotalUrlData.Whois);
                    commandsql.Parameters.AddWithValue("@MaliciousCount", parsedVirusTotalUrlData.MaliciousCount);
                    commandsql.Parameters.AddWithValue("@SuspiciousCount", parsedVirusTotalUrlData.SuspiciousCount);
                    commandsql.Parameters.AddWithValue("@UndetectedCount", parsedVirusTotalUrlData.UndetectedCount);
                    commandsql.Parameters.AddWithValue("@HarmlessCount", parsedVirusTotalUrlData.HarmlessCount);
                    commandsql.Parameters.AddWithValue("@TimeoutCount", parsedVirusTotalUrlData.TimeoutCount);
                    commandsql.Parameters.AddWithValue("@TotalVotesHarmless", parsedVirusTotalUrlData.TotalVotesHarmless);
                    commandsql.Parameters.AddWithValue("@TotalVotesMalicious", parsedVirusTotalUrlData.TotalVotesMalicious);
                    commandsql.Parameters.AddWithValue("@Categories", JsonSerializer.Serialize(parsedVirusTotalUrlData.Categories));
                    commandsql.Parameters.AddWithValue("@Tags", JsonSerializer.Serialize(parsedVirusTotalUrlData.Tags));
                    commandsql.Parameters.AddWithValue("@ThreatNames", JsonSerializer.Serialize(parsedVirusTotalUrlData.ThreatNames));
                    commandsql.Parameters.AddWithValue("@OutgoingLinks", JsonSerializer.Serialize(parsedVirusTotalUrlData.OutgoingLinks));
                    commandsql.Parameters.AddWithValue("@RedirectionChain", JsonSerializer.Serialize(parsedVirusTotalUrlData.RedirectionChain));

                    long result = (long)await commandsql.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return 0;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);

                    _logger.LogInformation("Данные успешно добавлены в таблицу VirusTotalUrl", DateTime.UtcNow.ToString());
                    return exec;
                }
            }
            catch (SQLiteException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            catch (InvalidOperationException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            catch (Exception EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            finally
            {
                try
                { if (connection != null) _poolSQLite?.ConnectionClose(connection); if (sQLiteTransaction != null) sQLiteTransaction.Dispose(); }
                catch { }
            }
        }
    }
}
