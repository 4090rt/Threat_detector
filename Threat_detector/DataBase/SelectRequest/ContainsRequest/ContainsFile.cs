using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;

namespace Threat_detector.DataBase.SelectRequest.ContainsRequest
{
    public class ContainsFile
    {
        private readonly ILogger<ContainsFile> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "containsfile";
        private bool _chekedIndex = false;

        public ContainsFile(ILogger<ContainsFile> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;

            Task.Run(async () => await Inithializate().ConfigureAwait(false));
        }

        public async Task Inithializate()
        {
            if (_chekedIndex) return;

            if (_chekedIndex == false)
            {
                await CreateIndex();
                bool result = await ProverkaIndex();
                _chekedIndex = result;
            }
        }

        public async Task<bool> SelectMethod(string Filename, CancellationToken cancellation)
        {
            if (string.IsNullOrEmpty(Filename))
            return false;

            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQlite.ConnectionOpen();

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    commandsql.Parameters.AddWithValue("@F", Filename);

                    var result = await commandsql.ExecuteNonQueryAsync().ConfigureAwait(false);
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

                string command = "CREATE INDEX IF NOT EXISTS IX_FileGeneral on FileGeneral(Filename)";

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

                string command = "SSELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'IX_FileGeneral' and tbl_name = 'FileGeneral'";

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    int result = await commandsql.ExecuteNonQueryAsync().ConfigureAwait(false);
                    bool exec = result > 0;
                    if (exec)
                        _logger.LogInformation("Индекс IX_FileGeneral существует в таблице FileGeneral", DateTime.UtcNow.ToString());
                    else
                        _logger.LogWarning("Индекс IX_FileGeneral не существует в таблице FileGeneral", DateTime.UtcNow.ToString());

                    return exec;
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
