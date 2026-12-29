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
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus
{
    public class InsertURLHausDomain
    {
        private readonly ILogger<InsertURLHausDomain> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "inserturlhausdomain";

        public InsertURLHausDomain(ILogger<InsertURLHausDomain> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedUrlhausData parsedUrlhausData, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                if (parsedUrlhausData == null)
                    return 0;

                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string comand = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlcmmand = new SQLiteCommand(comand, connection, sQLiteTransaction))
                {
                    sqlcmmand.Parameters.AddWithValue("@QueryStatus", parsedUrlhausData.QueryStatus);
                    sqlcmmand.Parameters.AddWithValue("@UrlhausReference", parsedUrlhausData.UrlhausReference);
                    sqlcmmand.Parameters.AddWithValue("@Host", parsedUrlhausData.Host);
                    sqlcmmand.Parameters.AddWithValue("@FirstSeen", parsedUrlhausData.FirstSeen);
                    sqlcmmand.Parameters.AddWithValue("@UrlCount", parsedUrlhausData.UrlCount);
                    sqlcmmand.Parameters.AddWithValue("@SpamhausDbl", parsedUrlhausData.SpamhausDbl);
                    sqlcmmand.Parameters.AddWithValue("@Surbl", parsedUrlhausData.Surbl);
                    sqlcmmand.Parameters.AddWithValue("@Urls", parsedUrlhausData.Urls);
                    sqlcmmand.Parameters.AddWithValue("@Threats", parsedUrlhausData.Threats);
                    sqlcmmand.Parameters.AddWithValue("@Tags", parsedUrlhausData.Tags);

                    long result = (long)await sqlcmmand.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return 0;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);
                    _logger.LogInformation("Данные успешно добавлены в таблицу URLHausDomain", DateTime.UtcNow.ToString());
                    return exec;
                }
            }
            catch (SQLiteException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            catch (InvalidOperationException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            catch (Exception EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            finally
            {
                try
                { if (connection != null) _poolSQLite?.ConnectionClose(connection); if (sQLiteTransaction != null) sQLiteTransaction.Dispose(); }
                catch { }
            }
        }
    }
}
