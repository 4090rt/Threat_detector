using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender;
using Threat_detector.DataBase.PoolConnection;

namespace Threat_detector.DataBase.InsertRequests.InsertMainTable
{
    public class InsertMain
    {
        private readonly ILogger<InsertMain> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertmain";

        public InsertMain(ILogger<InsertMain> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<bool> InsertMethod(string operationname, string objectvalue, long? idDomain, long? idUrl, long? idFile, CancellationToken cancellationToken)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlitecommand = new SQLiteCommand(command, connection, sQLiteTransaction))
                {
                    sqlitecommand.Parameters.AddWithValue("@Operation_type", operationname);
                    sqlitecommand.Parameters.AddWithValue("@object_value", objectvalue);
                    sqlitecommand.Parameters.AddWithValue("@DateATC", DateTime.UtcNow);
                    sqlitecommand.Parameters.AddWithValue("@GeneralDomain", idDomain);
                    sqlitecommand.Parameters.AddWithValue("@GeneralURL", idUrl);
                    sqlitecommand.Parameters.AddWithValue("@GeneralFile", idFile);

                    long result = (long)await sqlitecommand.ExecuteScalarAsync().ConfigureAwait(false);
                    bool exec = result > 0;
                    if (exec)
                    {
                        _logger.LogInformation("Данные успешно добавлены в таблицу MainTable", DateTime.UtcNow.ToString());
                        return true;
                    }
                    else return false;
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return false;
                }
                else return false;
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return false;
                }
                else
                {
                    return false;
                }
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return false;
                }
                else
                {
                    return false;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return false;
                }
                else
                {
                    return false;
                }
            }
            finally
            {
                if (connection != null)
                    await _poolSQLite.ConnectionClose(connection);
                if (sQLiteTransaction != null)
                    sQLiteTransaction.Dispose();
            }
        }
    }
}
