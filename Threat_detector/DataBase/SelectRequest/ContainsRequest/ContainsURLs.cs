using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.Extensions;

namespace Threat_detector.DataBase.SelectRequest.ContainsRequest
{
    public class ContainsURLs
    {
        private readonly ILogger<ContainsURLs> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "containsurl";
        private bool _chekedIndex = false;

        public ContainsURLs(ILogger<ContainsURLs> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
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
                await CreateIndex().ConfigureAwait(false);
                bool result = await ProverkaIndex().ConfigureAwait(false);
                _chekedIndex = result;
            }
        }

        public async Task<bool> SelectMethod(string url, CancellationToken cancellation)
        {
            if (string.IsNullOrEmpty(url))
                return false;
            SQLiteConnection connection = null;
            try
            { 
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);
                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqliteCommand = new SQLiteCommand(command, connection))
                {
                    sqliteCommand.Parameters.AddWithValue("@U", url.FormatedString());

                    var result = await sqliteCommand.ExecuteScalarAsync().ConfigureAwait(false);
                    string stringresult = Convert.ToString(result) ?? string.Empty;

                    if (stringresult != string.Empty && stringresult != "")
                    {
                        return true;
                    }
                    else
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

        public async Task CreateIndex()
        {
            SQLiteConnection connection = null;
            try 
            {
                connection = await _poolSQlite.ConnectionOpen();

                string command = "CREATE INDEX IF NOT EXISTS IX_UrlGeneral ON UrlGeneral(UrlName)";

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
                connection = await _poolSQlite.ConnectionOpen();

                string command = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'IX_UrlGeneral' AND tbl_name = 'UrlGeneral'";

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    var result = await commandsql.ExecuteNonQueryAsync().ConfigureAwait(false);
                    bool exec = Convert.ToInt32(result) == 1;
                    if (exec)
                    {
                        _logger.LogInformation("Индекс IX_UrlGeneral существует в таблице UrlGeneral", DateTime.UtcNow.ToString());
                        return true;
                    }
                    else
                    {
                        _logger.LogWarning("Индекс IX_UrlGeneral не существует в таблице UrlGeneral", DateTime.UtcNow.ToString());
                        return false;
                    }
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
