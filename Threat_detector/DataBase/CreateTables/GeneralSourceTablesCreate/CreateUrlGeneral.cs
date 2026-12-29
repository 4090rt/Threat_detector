using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus;
using Threat_detector.DataBase.PoolConnection;

namespace Threat_detector.DataBase.CreateTables.GeneralSourceTablesCreate
{
    public class CreateUrlGeneral
    {
        private readonly ILogger<CreateUrlGeneral> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "createurlgeneral";

        public CreateUrlGeneral(ILogger<CreateUrlGeneral> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<bool> CreateTableMthod()
        { 
            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    int result = await commandsql.ExecuteNonQueryAsync().ConfigureAwait(false);
                    bool exec = result > 0;

                    if (exec)
                        _logger.LogInformation("Локальная база данных инициализирована:Общая доменная таблица DomainGeneral создана", DateTime.UtcNow.ToString());
                    return exec;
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
                if (connection != null)
                {
                    _poolSQLite?.ConnectionClose(connection);
                }
            }
        }
    }
}
