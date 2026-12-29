using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DataBase.SelectRequest.SelectResults;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.SelectRequest.SelectVirusTotalDomainTables
{
    public class SelectDomainV
    {
        private readonly ILogger<SelectDomainV> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selectdomainv";
        private bool _chekedIndex = false;

        public SelectDomainV(ILogger<SelectDomainV> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedDomainData> SelectMethod(long? id, CancellationToken cancellationToken)
        {
            SQLiteConnection connection = null;
            ParsedDomainData data = null;
            try
            {
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlcommand = new SQLiteCommand(command, connection))
                {
                    sqlcommand.Parameters.Add("@Id");
                    sqlcommand.Parameters["@Id"].Value = id;

                    var result = await sqlcommand.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        data = new ParsedDomainData()
                        {
                            // Идентификаторы
                            DomainId = result["DomainId"] != DBNull.Value ? result["DomainId"].ToString() : string.Empty,
                            DomainType = result["DomainType"] != DBNull.Value ? result["DomainType"].ToString() : string.Empty,

                            // Основная информация о домене
                            Tld = result["Tld"] != DBNull.Value ? result["Tld"].ToString() : string.Empty,
                            Registrar = result["Registrar"] != DBNull.Value ? result["Registrar"].ToString() : string.Empty,
                            Reputation = result["Reputation"] != DBNull.Value ? Convert.ToInt32(result["Reputation"]) : 0,

                            // Даты (Unix timestamp)
                            CreationDate = result["CreationDate"] != DBNull.Value ? Convert.ToInt64(result["CreationDate"]) : 0,
                            ExpirationDate = result["ExpirationDate"] != DBNull.Value ? Convert.ToInt64(result["ExpirationDate"]) : 0,
                            LastUpdateDate = result["LastUpdateDate"] != DBNull.Value ? Convert.ToInt64(result["LastUpdateDate"]) : 0,
                            LastModificationDate = result["LastModificationDate"] != DBNull.Value ? Convert.ToInt64(result["LastModificationDate"]) : 0,
                            LastAnalysisDate = result["LastAnalysisDate"] != DBNull.Value ? Convert.ToInt64(result["LastAnalysisDate"]) : 0,
                            FirstSeenDate = result["FirstSeenDate"] != DBNull.Value ? Convert.ToInt64(result["FirstSeenDate"]) : 0,
                            WhoisDate = result["WhoisDate"] != DBNull.Value ? Convert.ToInt64(result["WhoisDate"]) : 0,
                            LastDnsRecordsDate = result["LastDnsRecordsDate"] != DBNull.Value ? Convert.ToInt64(result["LastDnsRecordsDate"]) : 0,

                            // Текстовые поля
                            Whois = result["Whois"] != DBNull.Value ? result["Whois"].ToString() : string.Empty,

                            // Статистика последнего анализа
                            MaliciousCount = result["MaliciousCount"] != DBNull.Value ? Convert.ToInt32(result["MaliciousCount"]) : 0,
                            SuspiciousCount = result["SuspiciousCount"] != DBNull.Value ? Convert.ToInt32(result["SuspiciousCount"]) : 0,
                            UndetectedCount = result["UndetectedCount"] != DBNull.Value ? Convert.ToInt32(result["UndetectedCount"]) : 0,
                            HarmlessCount = result["HarmlessCount"] != DBNull.Value ? Convert.ToInt32(result["HarmlessCount"]) : 0,
                            TimeoutCount = result["TimeoutCount"] != DBNull.Value ? Convert.ToInt32(result["TimeoutCount"]) : 0,

                            // Голоса
                            TotalVotesHarmless = result["TotalVotesHarmless"] != DBNull.Value ? Convert.ToInt32(result["TotalVotesHarmless"]) : 0,
                            TotalVotesMalicious = result["TotalVotesMalicious"] != DBNull.Value ? Convert.ToInt32(result["TotalVotesMalicious"]) : 0,

                            // JSON-поля (хранятся как TEXT)
                            Categories = DeserializeStringDictionary(result["Categories"]),
                            Tags = DeserializeStringList(result["Tags"]),
                            DnsRecords = DeserializeStringList(result["DnsRecords"]),

                            // RDAP
                            RdapObjectClassName = result["RdapObjectClassName"] != DBNull.Value ? result["RdapObjectClassName"].ToString() : string.Empty,
                            RdapLdhName = result["RdapLdhName"] != DBNull.Value ? result["RdapLdhName"].ToString() : string.Empty,
                            RdapHandle = result["RdapHandle"] != DBNull.Value ? result["RdapHandle"].ToString() : string.Empty,
                            RdapStatus = DeserializeStringList(result["RdapStatus"]),
                            RdapDelegationSigned = result["RdapDelegationSigned"] != DBNull.Value ? Convert.ToBoolean(result["RdapDelegationSigned"]) : false,
                            RdapZoneSigned = result["RdapZoneSigned"] != DBNull.Value ? Convert.ToBoolean(result["RdapZoneSigned"]) : false,
                            RdapMaxSigLife = result["RdapMaxSigLife"] != DBNull.Value ? Convert.ToInt64(result["RdapMaxSigLife"]) : 0,
                            RdapNameservers = DeserializeStringList(result["RdapNameservers"]),
                        };
                    }
                }

                return data ?? new ParsedDomainData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedDomainData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedDomainData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedDomainData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedDomainData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }

        private static Dictionary<string, string> DeserializeStringDictionary(object value)
        {
            if (value == null || value == DBNull.Value)
                return new Dictionary<string, string>();
            try
            {
                return JsonSerializer.Deserialize<Dictionary<string, string>>(value.ToString()) ?? new Dictionary<string, string>();
            }
            catch
            {
                return new Dictionary<string, string>();
            }
        }

        private static List<string> DeserializeStringList(object value)
        {
            if (value == null || value == DBNull.Value)
                return new List<string>();
            try
            {
                return JsonSerializer.Deserialize<List<string>>(value.ToString()) ?? new List<string>();
            }
            catch
            {
                return new List<string>();
            }
        }
    }
}
