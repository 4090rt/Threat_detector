using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.CreateTablesVirusTotal;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;

namespace Threat_detector.DataBase.CreateTables.CreateTableMetaDefender
{
    public class CreateTableMetaDefenderDomain
    {
        private readonly ILogger<CreateTableMetaDefenderDomain> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "createtablemetadefenderdomain";

        public CreateTableMetaDefenderDomain(ILogger<CreateTableMetaDefenderDomain> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<bool> CreateTableMethod()
        {
            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlitecommand = new SQLiteCommand(command, connection))
                {
                    int result = await sqlitecommand.ExecuteNonQueryAsync().ConfigureAwait(false);
                    bool exec = result > 0;

                    if (exec)
                        _logger.LogInformation("Локальная база данных инициализирована: таблица MetaDefenderDomains создана", DateTime.UtcNow.ToString());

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
                try
                { if (connection != null) _poolSQLite?.ConnectionClose(connection); }
                catch { }
            }
        }
    }
}
