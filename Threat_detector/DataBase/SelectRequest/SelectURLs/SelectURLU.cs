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
    public class SelectURLU
    {
        private readonly ILogger<SelectURLU> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selecturlu";

        public SelectURLU(ILogger<SelectURLU> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedUrlhausUrlData> SelectMethod(long? id, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            try
            {
                if (id == null || id <= 0)
                    return new ParsedUrlhausUrlData();

                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    commandsql.Parameters.AddWithValue("@Id", id);

                    var result = await commandsql.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        var data = new ParsedUrlhausUrlData
                        {
                            QueryStatus = result["QueryStatus"] != DBNull.Value ? result["QueryStatus"].ToString() ?? string.Empty : string.Empty,
                            Id = result["IdUrlhaus"] != DBNull.Value ? result["IdUrlhaus"].ToString() ?? string.Empty : string.Empty,
                            UrlhausReference = result["UrlhausReference"] != DBNull.Value ? result["UrlhausReference"].ToString() ?? string.Empty : string.Empty,
                            Url = result["Url"] != DBNull.Value ? result["Url"].ToString() ?? string.Empty : string.Empty,
                            UrlStatus = result["UrlStatus"] != DBNull.Value ? result["UrlStatus"].ToString() ?? string.Empty : string.Empty,
                            UrlHost = result["UrlHost"] != DBNull.Value ? result["UrlHost"].ToString() ?? string.Empty : string.Empty,
                            DateAdded = result["DateAdded"] != DBNull.Value ? result["DateAdded"].ToString() ?? string.Empty : string.Empty,
                            LastOnline = result["LastOnline"] != DBNull.Value ? result["LastOnline"].ToString() ?? string.Empty : string.Empty,
                            Threat = result["Threat"] != DBNull.Value ? result["Threat"].ToString() ?? string.Empty : string.Empty,
                            SpamhausDbl = result["SpamhausDbl"] != DBNull.Value ? result["SpamhausDbl"].ToString() ?? string.Empty : string.Empty,
                            Surbl = result["Surbl"] != DBNull.Value ? result["Surbl"].ToString() ?? string.Empty : string.Empty,
                            Reporter = result["Reporter"] != DBNull.Value ? result["Reporter"].ToString() ?? string.Empty : string.Empty,
                            Larted = result["Larted"] != DBNull.Value ? result["Larted"].ToString() ?? string.Empty : string.Empty,
                            TakedownTimeSeconds = result["TakedownTimeSeconds"] != DBNull.Value ? result["TakedownTimeSeconds"].ToString() ?? string.Empty : string.Empty,
                            Tags = result["Tags"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["Tags"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            PayloadFilenames = result["PayloadFilenames"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["PayloadFilenames"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            PayloadSignatures = result["PayloadSignatures"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["PayloadSignatures"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            PayloadFileTypes = result["PayloadFileTypes"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["PayloadFileTypes"].ToString() ?? "[]") ?? new List<string>() : new List<string>(),
                            PayloadSha256 = result["PayloadSha256"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["PayloadSha256"].ToString() ?? "[]") ?? new List<string>() : new List<string>()
                        };
                        return data;
                    }
                }
                return new ParsedUrlhausUrlData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausUrlData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausUrlData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausUrlData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausUrlData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
