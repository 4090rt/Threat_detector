using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text;
using System.Text.Json;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus
{
    public class InsertRequestFile
    {
        private readonly ILogger<InsertRequestFile> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "inserturlhausfile";

        public InsertRequestFile(ILogger<InsertRequestFile> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedUrlhausFileData parsedUrlhausFileData, CancellationToken cancellationToken)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection, sQLiteTransaction))
                {
                    commandsql.Parameters.AddWithValue("@QueryStatus", parsedUrlhausFileData.QueryStatus);
                    commandsql.Parameters.AddWithValue("@Md5Hash", parsedUrlhausFileData.Md5Hash);
                    commandsql.Parameters.AddWithValue("@Sha256Hash", parsedUrlhausFileData.Sha256Hash);
                    commandsql.Parameters.AddWithValue("@FileType", parsedUrlhausFileData.FileType);
                    commandsql.Parameters.AddWithValue("@FileSize", parsedUrlhausFileData.FileSize);
                    commandsql.Parameters.AddWithValue("@Signature", parsedUrlhausFileData.Signature);
                    commandsql.Parameters.AddWithValue("@FirstSeen", parsedUrlhausFileData.FirstSeen);
                    commandsql.Parameters.AddWithValue("@LastSeen", parsedUrlhausFileData.LastSeen);
                    commandsql.Parameters.AddWithValue("@UrlCount", parsedUrlhausFileData.UrlCount);
                    commandsql.Parameters.AddWithValue("@UrlhausDownload", parsedUrlhausFileData.UrlhausDownload);
                    commandsql.Parameters.AddWithValue("@VirusTotal", parsedUrlhausFileData.VirusTotal);
                    commandsql.Parameters.AddWithValue("@Imphash", parsedUrlhausFileData.Imphash);
                    commandsql.Parameters.AddWithValue("@Ssdeep", parsedUrlhausFileData.Ssdeep);
                    commandsql.Parameters.AddWithValue("@Tlsh", parsedUrlhausFileData.Tlsh);
                    commandsql.Parameters.AddWithValue("@Magika", parsedUrlhausFileData.Magika);
                    commandsql.Parameters.AddWithValue("@Urls", JsonSerializer.Serialize(parsedUrlhausFileData.Urls));

                    long? result = (long?)await commandsql.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return exec;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);

                    _logger.LogInformation("Данные успешно добавлены в таблицу  URLHausFile", DateTime.UtcNow.ToString());
                    return exec;
                }
            }
            catch (SQLiteException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync(cancellationToken).ConfigureAwait(false);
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
                    await sQLiteTransaction.RollbackAsync(cancellationToken).ConfigureAwait(false);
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
                    await sQLiteTransaction.RollbackAsync(cancellationToken).ConfigureAwait(false);
                    return 0;
                }
                else
                    return 0;
            }
            finally
            {
                try
                { if (connection != null) await _poolSQLite.ConnectionClose(connection); if (sQLiteTransaction != null) sQLiteTransaction.Dispose(); }
                catch (Exception ex) { }
            }
        }
    }
}
