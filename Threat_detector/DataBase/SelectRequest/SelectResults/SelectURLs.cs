using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.DbTablesDataModel.Generals;
using Threat_detector.Extensions;

namespace Threat_detector.DataBase.SelectRequest.SelectResults
{
    public class SelectURLs
    {
        private readonly ILogger<SelectURLs> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selecturls";
        private bool _chekedIndex = false;

        public SelectURLs(ILogger<SelectURLs> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;

            Task.Run(async () => await Inithializate()).ConfigureAwait(false);
        }

        public async Task Inithializate()
        {
            if (_chekedIndex) return;

            if (_chekedIndex == false)
            {
                await CreateIndex();
                _chekedIndex = await ProverkaIndex();
            }
        }

        public async Task<UrlData> SelectMethod(string url, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            try
            {
                if (string.IsNullOrEmpty(url))
                    return new UrlData();

                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlcommand = new SQLiteCommand(command, connection))
                {
                    sqlcommand.Parameters.AddWithValue("@U", url.FormatedString());
                    var result = await sqlcommand.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        var urldata = new UrlData
                        {
                            UrlName = result["UrlName"]?.ToString(),
                            DateATC = result["DateATC"]?.ToString(),
                            VirusTotalID = result["VirusTotalID"] != DBNull.Value ? Convert.ToInt64(result["VirusTotalID"]) : (long?)null,
                            MetaDefenderID = result["MetaDefenderID"] != DBNull.Value ? Convert.ToInt64(result["MetaDefenderID"]) : (long?)null,
                            URLHausID = result["URLHausID"] != DBNull.Value ? Convert.ToInt64(result["URLHausID"]) : (long?)null
                        };
                    }
                    return new UrlData();
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new UrlData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new UrlData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new UrlData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new UrlData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }

        public async Task CreateIndex()
        {
            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = "CREATE INDEX IF NOT EXISTS IX_URLName_Select on UrlGeneral(UrlName)";

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                     await commandsql.ExecuteNonQueryAsync().ConfigureAwait(false);
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }

        public async Task<bool> ProverkaIndex()
        {
            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'IX_URLName_Select' AND tbl_name = 'UrlGeneral'";

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    var result = await commandsql.ExecuteScalarAsync().ConfigureAwait(false);
                    if (result != null && result != DBNull.Value)
                    {
                        int count = Convert.ToInt32(result);
                        return count > 0;
                    }
                    return false;
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
