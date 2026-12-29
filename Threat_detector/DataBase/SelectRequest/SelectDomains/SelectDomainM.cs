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

namespace Threat_detector.DataBase.SelectRequest.SelectDomains
{
    public class SelectDomainM
    {
        private readonly ILogger<SelectDomainM> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selectdomainm";

        public SelectDomainM(ILogger<SelectDomainM> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedMetaDefenderData> SelectMethod(long? id, CancellationToken cancellationToken)
        {
            SQLiteConnection connection = null;
            ParsedMetaDefenderData data = null;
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
                        data = new ParsedMetaDefenderData
                        {
                            // Общая информация
                            Address = result["Address"] != DBNull.Value ? result["Address"].ToString() : string.Empty,
                            LookupStartTime = result["LookupStartTime"] != DBNull.Value ? result["LookupStartTime"].ToString() : string.Empty,
                            DetectedBy = result["DetectedBy"] != DBNull.Value ? Convert.ToInt32(result["DetectedBy"]) : 0,
                            SourcesCount = result["SourcesCount"] != DBNull.Value ? Convert.ToInt32(result["SourcesCount"]) : 0,
                            BenignCount = result["BenignCount"] != DBNull.Value ? Convert.ToInt32(result["BenignCount"]) : 0,

                            // JSON-поля (хранятся как TEXT)
                            SourcesSummary = DeserializeStringList(result["SourcesSummary"]),

                            // WHOIS
                            WhoisDomainName = result["WhoisDomainName"] != DBNull.Value ? result["WhoisDomainName"].ToString() : string.Empty,
                            WhoisRegistrarName = result["WhoisRegistrarName"] != DBNull.Value ? result["WhoisRegistrarName"].ToString() : string.Empty,
                            WhoisCreateDate = result["WhoisCreateDate"] != DBNull.Value ? result["WhoisCreateDate"].ToString() : string.Empty,
                            WhoisExpireDate = result["WhoisExpireDate"] != DBNull.Value ? result["WhoisExpireDate"].ToString() : string.Empty,
                            WhoisNameServers = result["WhoisNameServers"] != DBNull.Value ? result["WhoisNameServers"].ToString() : string.Empty,
                            WhoisAuditUpdateDate = result["WhoisAuditUpdateDate"] != DBNull.Value ? result["WhoisAuditUpdateDate"].ToString() : string.Empty,
                            WhoisContactEmail = result["WhoisContactEmail"] != DBNull.Value ? result["WhoisContactEmail"].ToString() : string.Empty,
                            WhoisRegCreateDate = result["WhoisRegCreateDate"] != DBNull.Value ? result["WhoisRegCreateDate"].ToString() : string.Empty,
                            WhoisRegExpireDate = result["WhoisRegExpireDate"] != DBNull.Value ? result["WhoisRegExpireDate"].ToString() : string.Empty,
                            WhoisRegUpdateDate = result["WhoisRegUpdateDate"] != DBNull.Value ? result["WhoisRegUpdateDate"].ToString() : string.Empty,
                            WhoisRegistrantOrganization = result["WhoisRegistrantOrganization"] != DBNull.Value ? result["WhoisRegistrantOrganization"].ToString() : string.Empty,
                            WhoisRegistrantName = result["WhoisRegistrantName"] != DBNull.Value ? result["WhoisRegistrantName"].ToString() : string.Empty,
                            WhoisRegistrantStreet = result["WhoisRegistrantStreet"] != DBNull.Value ? result["WhoisRegistrantStreet"].ToString() : string.Empty,
                            WhoisRegistrantCity = result["WhoisRegistrantCity"] != DBNull.Value ? result["WhoisRegistrantCity"].ToString() : string.Empty,
                            WhoisRegistrantState = result["WhoisRegistrantState"] != DBNull.Value ? result["WhoisRegistrantState"].ToString() : string.Empty,
                            WhoisRegistrantPostalCode = result["WhoisRegistrantPostalCode"] != DBNull.Value ? result["WhoisRegistrantPostalCode"].ToString() : string.Empty,
                            WhoisRegistrantCountry = result["WhoisRegistrantCountry"] != DBNull.Value ? result["WhoisRegistrantCountry"].ToString() : string.Empty,
                            WhoisRegistrantEmail = result["WhoisRegistrantEmail"] != DBNull.Value ? result["WhoisRegistrantEmail"].ToString() : string.Empty,
                            WhoisRegistrantPhone = result["WhoisRegistrantPhone"] != DBNull.Value ? result["WhoisRegistrantPhone"].ToString() : string.Empty,
                        };
                    }
                }

                return data ?? new ParsedMetaDefenderData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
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
