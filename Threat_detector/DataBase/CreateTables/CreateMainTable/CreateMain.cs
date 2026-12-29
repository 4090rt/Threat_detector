using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DataBase.SelectRequest.SelectDomains;

namespace Threat_detector.DataBase.CreateTables.CreateMainTable
{
    public class CreateMain
    {
        private readonly ILogger<CreateMain> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "createmain";

        public CreateMain(ILogger<CreateMain> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<bool> CreateMethod()
        {
            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand pragma = new SQLiteCommand("PRAGMA foreign_keys = ON", connection))
                {
                    await pragma.ExecuteNonQueryAsync().ConfigureAwait(false);
                }

                await using (SQLiteCommand sqlitecommand = new SQLiteCommand(command, connection))
                {
                    int result = await sqlitecommand.ExecuteNonQueryAsync().ConfigureAwait(false);
                    bool exec = result > 0;
                    if (exec)
                    {
                        _logger.LogInformation("Локальная база данных инициализирована: таблица MainTable создана", DateTime.UtcNow.ToString());
                        return true;
                    }
                    else
                        return false;
                }
            }
            catch (SQLiteException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (InvalidOperationException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (Exception EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                return false;
            }
            finally
            {
                try
                { if (connection != null) _poolSQlite?.ConnectionClose(connection); }
                catch { }
            }
        }
    }
}
