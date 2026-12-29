using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus
{
    public class InsertRequestURLHausUrl
    {
        private readonly ILogger<InsertRequestURLHausUrl> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "inserturlhausurl";

        public InsertRequestURLHausUrl(ILogger<InsertRequestURLHausUrl> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedUrlhausUrlData parsedUrlhausUrlData, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                if (parsedUrlhausUrlData == null)
                    return 0;

                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string comand = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlcmmand = new SQLiteCommand(comand, connection, sQLiteTransaction))
                {
                    sqlcmmand.Parameters.AddWithValue("@QueryStatus", parsedUrlhausUrlData.QueryStatus);
                    sqlcmmand.Parameters.AddWithValue("@IdUrlhaus", parsedUrlhausUrlData.Id);
                    sqlcmmand.Parameters.AddWithValue("@UrlhausReference", parsedUrlhausUrlData.UrlhausReference);
                    sqlcmmand.Parameters.AddWithValue("@Url", parsedUrlhausUrlData.Url);
                    sqlcmmand.Parameters.AddWithValue("@UrlStatus", parsedUrlhausUrlData.UrlStatus);
                    sqlcmmand.Parameters.AddWithValue("@UrlHost", parsedUrlhausUrlData.UrlHost);
                    sqlcmmand.Parameters.AddWithValue("@DateAdded", parsedUrlhausUrlData.DateAdded);
                    sqlcmmand.Parameters.AddWithValue("@LastOnline", parsedUrlhausUrlData.LastOnline);
                    sqlcmmand.Parameters.AddWithValue("@Threat", parsedUrlhausUrlData.Threat);
                    sqlcmmand.Parameters.AddWithValue("@SpamhausDbl", parsedUrlhausUrlData.SpamhausDbl);
                    sqlcmmand.Parameters.AddWithValue("@Surbl", parsedUrlhausUrlData.Surbl);
                    sqlcmmand.Parameters.AddWithValue("@Reporter", parsedUrlhausUrlData.Reporter);
                    sqlcmmand.Parameters.AddWithValue("@Larted", parsedUrlhausUrlData.Larted);
                    sqlcmmand.Parameters.AddWithValue("@TakedownTimeSeconds", parsedUrlhausUrlData.TakedownTimeSeconds);
                    sqlcmmand.Parameters.AddWithValue("@Tags", JsonSerializer.Serialize(parsedUrlhausUrlData.Tags));
                    sqlcmmand.Parameters.AddWithValue("@PayloadFilenames", JsonSerializer.Serialize(parsedUrlhausUrlData.PayloadFilenames));
                    sqlcmmand.Parameters.AddWithValue("@PayloadSignatures", JsonSerializer.Serialize(parsedUrlhausUrlData.PayloadSignatures));
                    sqlcmmand.Parameters.AddWithValue("@PayloadFileTypes", JsonSerializer.Serialize(parsedUrlhausUrlData.PayloadFileTypes));
                    sqlcmmand.Parameters.AddWithValue("@PayloadSha256", JsonSerializer.Serialize(parsedUrlhausUrlData.PayloadSha256));

                    long result = (long)await sqlcmmand.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return 0;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);
                    _logger.LogInformation("Данные успешно добавлены в таблицу URLHausUrl", DateTime.UtcNow.ToString());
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
