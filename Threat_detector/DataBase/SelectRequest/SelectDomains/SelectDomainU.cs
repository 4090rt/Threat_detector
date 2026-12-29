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
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.SelectRequest.SelectDomains
{
    public class SelectDomainU
    {
        private readonly ILogger<SelectDomainU> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selectdomainu";

        public SelectDomainU(ILogger<SelectDomainU> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedUrlhausData> SelectMethod(long? id, CancellationToken cancellationToken)
        {
            SQLiteConnection connection = null;
            ParsedUrlhausData data = null;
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
                        data = new ParsedUrlhausData
                        {
                            QueryStatus = result["QueryStatus"] != DBNull.Value ? result["QueryStatus"].ToString() : string.Empty,
                            UrlhausReference = result["UrlhausReference"] != DBNull.Value ? result["UrlhausReference"].ToString() : string.Empty,
                            Host = result["Host"] != DBNull.Value ? result["Host"].ToString() : string.Empty,
                            FirstSeen = result["FirstSeen"] != DBNull.Value ? result["FirstSeen"].ToString() : string.Empty,
                            UrlCount = result["UrlCount"] != DBNull.Value ? result["UrlCount"].ToString() : string.Empty,
                            SpamhausDbl = result["SpamhausDbl"] != DBNull.Value ? result["SpamhausDbl"].ToString() : string.Empty,
                            Surbl = result["Surbl"] != DBNull.Value ? result["Surbl"].ToString() : string.Empty,
                            Urls = DeserializeStringList(result["Urls"]),
                            Threats = DeserializeStringList(result["Threats"]),
                            Tags = DeserializeStringList(result["Tags"]),
                        };
                    }
                }

                return data ?? new ParsedUrlhausData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausData();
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
