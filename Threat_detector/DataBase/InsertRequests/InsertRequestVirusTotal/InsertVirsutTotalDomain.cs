using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.CreateTablesURLHaus;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal
{
    public class InsertVirsutTotalDomain
    {
        private readonly ILogger<InsertVirsutTotalDomain> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertvirsuttotaldomain";

        public InsertVirsutTotalDomain(ILogger<InsertVirsutTotalDomain> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedDomainData parsedDomainData, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                if (parsedDomainData == null)
                    return 0;

                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection, sQLiteTransaction))
                {
                    commandsql.Parameters.AddWithValue("@DomainId", parsedDomainData.DomainId);
                    commandsql.Parameters.AddWithValue("@DomainType", parsedDomainData.DomainType);
                    commandsql.Parameters.AddWithValue("@Tld", parsedDomainData.Tld);
                    commandsql.Parameters.AddWithValue("@Registrar", parsedDomainData.Registrar);
                    commandsql.Parameters.AddWithValue("@Reputation", parsedDomainData.Reputation);
                    commandsql.Parameters.AddWithValue("@CreationDate", parsedDomainData.CreationDate);
                    commandsql.Parameters.AddWithValue("@ExpirationDate", parsedDomainData.ExpirationDate);
                    commandsql.Parameters.AddWithValue("@LastUpdateDate", parsedDomainData.LastUpdateDate);
                    commandsql.Parameters.AddWithValue("@LastModificationDate", parsedDomainData.LastModificationDate);
                    commandsql.Parameters.AddWithValue("@LastAnalysisDate", parsedDomainData.LastAnalysisDate);
                    commandsql.Parameters.AddWithValue("@FirstSeenDate", parsedDomainData.FirstSeenDate);
                    commandsql.Parameters.AddWithValue("@WhoisDate", parsedDomainData.WhoisDate);
                    commandsql.Parameters.AddWithValue("@LastDnsRecordsDate", parsedDomainData.LastDnsRecordsDate);
                    commandsql.Parameters.AddWithValue("@Whois", parsedDomainData.Whois);
                    commandsql.Parameters.AddWithValue("@MaliciousCount", parsedDomainData.MaliciousCount);
                    commandsql.Parameters.AddWithValue("@SuspiciousCount", parsedDomainData.SuspiciousCount);
                    commandsql.Parameters.AddWithValue("@UndetectedCount", parsedDomainData.UndetectedCount);
                    commandsql.Parameters.AddWithValue("@HarmlessCount", parsedDomainData.HarmlessCount);
                    commandsql.Parameters.AddWithValue("@TimeoutCount", parsedDomainData.TimeoutCount);
                    commandsql.Parameters.AddWithValue("@TotalVotesHarmless", parsedDomainData.TotalVotesHarmless);
                    commandsql.Parameters.AddWithValue("@TotalVotesMalicious", parsedDomainData.TotalVotesMalicious);
                    commandsql.Parameters.AddWithValue("@Categories", JsonSerializer.Serialize(parsedDomainData.Categories));
                    commandsql.Parameters.AddWithValue("@Tags", JsonSerializer.Serialize(parsedDomainData.Tags));
                    commandsql.Parameters.AddWithValue("@DnsRecords", JsonSerializer.Serialize(parsedDomainData.DnsRecords));
                    commandsql.Parameters.AddWithValue("@RdapObjectClassName", parsedDomainData.RdapObjectClassName);
                    commandsql.Parameters.AddWithValue("@RdapLdhName", parsedDomainData.RdapLdhName);
                    commandsql.Parameters.AddWithValue("@RdapHandle", parsedDomainData.RdapHandle);
                    commandsql.Parameters.AddWithValue("@RdapStatus", JsonSerializer.Serialize(parsedDomainData.RdapStatus));
                    commandsql.Parameters.AddWithValue("@RdapDelegationSigned", parsedDomainData.RdapDelegationSigned);
                    commandsql.Parameters.AddWithValue("@RdapZoneSigned", parsedDomainData.RdapZoneSigned);
                    commandsql.Parameters.AddWithValue("@RdapMaxSigLife", parsedDomainData.RdapMaxSigLife);
                    commandsql.Parameters.AddWithValue("@RdapNameservers", JsonSerializer.Serialize(parsedDomainData.RdapNameservers));

                    long result = (long)await commandsql.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return 0;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);

                    _logger.LogInformation("Данные успешно добавлены в таблицу  VirsutTotalDomain", DateTime.UtcNow.ToString());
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
