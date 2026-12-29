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
using Threat_detector.Parsers.ParseHostRequest;

namespace Threat_detector.DataBase.SelectRequest.SelectURLs
{
    public class SelectURLM
    {
        private readonly ILogger<SelectURLM> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selecturlm";

        public SelectURLM(ILogger<SelectURLM> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedMetaDefenderUrlData> SelectMethod(long? id, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            try
            {
                if (id == null || id <= 0)
                    return new ParsedMetaDefenderUrlData();

                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    commandsql.Parameters.AddWithValue("@Id", id);

                    var result = await commandsql.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        var data = new ParsedMetaDefenderUrlData
                        {
                            Address = result["Address"] != DBNull.Value ? result["Address"].ToString() ?? string.Empty : string.Empty,
                            LookupStartTime = result["LookupStartTime"] != DBNull.Value ? result["LookupStartTime"].ToString() ?? string.Empty : string.Empty,
                            DetectedBy = result["DetectedBy"] != DBNull.Value ? Convert.ToInt32(result["DetectedBy"]) : 0,
                            SourcesCount = result["SourcesCount"] != DBNull.Value ? Convert.ToInt32(result["SourcesCount"]) : 0,
                            SourcesSummary = result["SourcesSummary"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["SourcesSummary"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            WhoisDomainName = result["WhoisDomainName"] != DBNull.Value ? result["WhoisDomainName"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrarName = result["WhoisRegistrarName"] != DBNull.Value ? result["WhoisRegistrarName"].ToString() ?? string.Empty : string.Empty,
                            WhoisCreateDate = result["WhoisCreateDate"] != DBNull.Value ? result["WhoisCreateDate"].ToString() ?? string.Empty : string.Empty,
                            WhoisExpireDate = result["WhoisExpireDate"] != DBNull.Value ? result["WhoisExpireDate"].ToString() ?? string.Empty : string.Empty,
                            WhoisNameServers = result["WhoisNameServers"] != DBNull.Value ? result["WhoisNameServers"].ToString() ?? string.Empty : string.Empty,
                            WhoisAuditUpdateDate = result["WhoisAuditUpdateDate"] != DBNull.Value ? result["WhoisAuditUpdateDate"].ToString() ?? string.Empty : string.Empty,
                            WhoisContactEmail = result["WhoisContactEmail"] != DBNull.Value ? result["WhoisContactEmail"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegCreateDate = result["WhoisRegCreateDate"] != DBNull.Value ? result["WhoisRegCreateDate"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegExpireDate = result["WhoisRegExpireDate"] != DBNull.Value ? result["WhoisRegExpireDate"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegUpdateDate = result["WhoisRegUpdateDate"] != DBNull.Value ? result["WhoisRegUpdateDate"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantOrganization = result["WhoisRegistrantOrganization"] != DBNull.Value ? result["WhoisRegistrantOrganization"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantName = result["WhoisRegistrantName"] != DBNull.Value ? result["WhoisRegistrantName"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantStreet = result["WhoisRegistrantStreet"] != DBNull.Value ? result["WhoisRegistrantStreet"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantCity = result["WhoisRegistrantCity"] != DBNull.Value ? result["WhoisRegistrantCity"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantState = result["WhoisRegistrantState"] != DBNull.Value ? result["WhoisRegistrantState"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantPostalCode = result["WhoisRegistrantPostalCode"] != DBNull.Value ? result["WhoisRegistrantPostalCode"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantCountry = result["WhoisRegistrantCountry"] != DBNull.Value ? result["WhoisRegistrantCountry"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantEmail = result["WhoisRegistrantEmail"] != DBNull.Value ? result["WhoisRegistrantEmail"].ToString() ?? string.Empty : string.Empty,
                            WhoisRegistrantPhone = result["WhoisRegistrantPhone"] != DBNull.Value ? result["WhoisRegistrantPhone"].ToString() ?? string.Empty : string.Empty
                        };
                        return data;
                    }
                }
                return new ParsedMetaDefenderUrlData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderUrlData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderUrlData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderUrlData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderUrlData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
