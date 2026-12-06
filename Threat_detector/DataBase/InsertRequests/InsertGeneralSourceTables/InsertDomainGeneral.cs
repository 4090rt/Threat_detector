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

namespace Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables
{
    public class InsertDomainGeneral
    {
        private readonly ILogger<InsertDomainGeneral> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertdomaingeneral";

        public InsertDomainGeneral(ILogger<InsertDomainGeneral> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<bool> InsertMethod(string domainName,long idV, long idM, long idU, CancellationToken cancellation)
        {
            if (string.IsNullOrEmpty(domainName))
            {
                _logger.LogError("❌ Пустое значение для domainName");
                return false;
            }

            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            try
            {
                connection = await _poolSQlite.ConnectionOpen();
                sQLiteTransaction = connection.BeginTransaction();

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlitecommand = new SQLiteCommand(command, connection, sQLiteTransaction))
                {
                    sqlitecommand.Parameters.AddWithValue("@DomainName", domainName);
                    sqlitecommand.Parameters.AddWithValue("@DateATC", DateTime.UtcNow);
                    sqlitecommand.Parameters.AddWithValue("@VirusTotalID", idV);
                    sqlitecommand.Parameters.AddWithValue("@MetaDefenderID", idM);
                    sqlitecommand.Parameters.AddWithValue("@URLHausID", idU);

                    int result = (int)await sqlitecommand.ExecuteScalarAsync().ConfigureAwait(false);
                    bool exec = result > 0;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);

                    if (exec)
                    {
                        _logger.LogInformation("Данные успешно добавлены в таблицу DomainGeneral", DateTime.UtcNow.ToString());
                        return true;
                    }
                    else
                        return false;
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
                else
                {
                    return false;
                }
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
                    _poolSQlite.ConnectionClose(connection);
                if (sQLiteTransaction != null)
                    sQLiteTransaction.Dispose();
            }
        }
    }
}
