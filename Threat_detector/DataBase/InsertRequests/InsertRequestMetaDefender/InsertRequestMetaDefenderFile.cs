using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text;
using System.Text.Json;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.InsertRequests.InsertRequestURLHaus;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender
{
    public class InsertRequestMetaDefenderFile
    {
        private readonly ILogger<InsertRequestMetaDefenderFile> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertmetadefenderfile";

        public InsertRequestMetaDefenderFile(ILogger<InsertRequestMetaDefenderFile> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedMetaDefenderFileData parsedMetaDefenderFileData, CancellationToken cancellationToken)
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
                    commandsql.Parameters.AddWithValue("@DataId", parsedMetaDefenderFileData.DataId);
                    commandsql.Parameters.AddWithValue("@FileId", parsedMetaDefenderFileData.FileId);
                    commandsql.Parameters.AddWithValue("@Sha256", parsedMetaDefenderFileData.Sha256);
                    commandsql.Parameters.AddWithValue("@Sha1", parsedMetaDefenderFileData.Sha1);
                    commandsql.Parameters.AddWithValue("@Status", parsedMetaDefenderFileData.Status);
                    commandsql.Parameters.AddWithValue("@InQueue", parsedMetaDefenderFileData.InQueue);
                    commandsql.Parameters.AddWithValue("@QueuePriority", parsedMetaDefenderFileData.QueuePriority);
                    commandsql.Parameters.AddWithValue("@Sandbox", parsedMetaDefenderFileData.Sandbox);
                    commandsql.Parameters.AddWithValue("@Stored", parsedMetaDefenderFileData.Stored);
                    commandsql.Parameters.AddWithValue("@ProcessProgressPercentage", parsedMetaDefenderFileData.ProcessProgressPercentage);
                    commandsql.Parameters.AddWithValue("@ProcessResult", parsedMetaDefenderFileData.ProcessResult);
                    commandsql.Parameters.AddWithValue("@ProcessBlockedReason", parsedMetaDefenderFileData.ProcessBlockedReason);
                    commandsql.Parameters.AddWithValue("@ProcessProfile", parsedMetaDefenderFileData.ProcessProfile);
                    commandsql.Parameters.AddWithValue("@ScanResultsStartTime", parsedMetaDefenderFileData.ScanResultsStartTime);
                    commandsql.Parameters.AddWithValue("@ScanResultsTotalTime", parsedMetaDefenderFileData.ScanResultsTotalTime);
                    commandsql.Parameters.AddWithValue("@ScanResultsTotalAvs", parsedMetaDefenderFileData.ScanResultsTotalAvs);
                    commandsql.Parameters.AddWithValue("@ScanResultsTotalDetectedAvs", parsedMetaDefenderFileData.ScanResultsTotalDetectedAvs);
                    commandsql.Parameters.AddWithValue("@ScanResultsProgressPercentage", parsedMetaDefenderFileData.ScanResultsProgressPercentage);
                    commandsql.Parameters.AddWithValue("@ScanAllResultA", parsedMetaDefenderFileData.ScanAllResultA);
                    commandsql.Parameters.AddWithValue("@CurrentAvResultA", parsedMetaDefenderFileData.CurrentAvResultA);
                    commandsql.Parameters.AddWithValue("@FileSize", parsedMetaDefenderFileData.FileSize);
                    commandsql.Parameters.AddWithValue("@UploadTimestamp", parsedMetaDefenderFileData.UploadTimestamp);
                    commandsql.Parameters.AddWithValue("@FileInfoMd5", parsedMetaDefenderFileData.FileInfoMd5);
                    commandsql.Parameters.AddWithValue("@FileInfoFileType", parsedMetaDefenderFileData.FileInfoFileType);
                    commandsql.Parameters.AddWithValue("@FileInfoFileTypeCategory", parsedMetaDefenderFileData.FileInfoFileTypeCategory);
                    commandsql.Parameters.AddWithValue("@FileInfoFileTypeDescription", parsedMetaDefenderFileData.FileInfoFileTypeDescription);
                    commandsql.Parameters.AddWithValue("@FileInfoFileTypeExtension", parsedMetaDefenderFileData.FileInfoFileTypeExtension);
                    commandsql.Parameters.AddWithValue("@FileInfoEncryptionStrength", parsedMetaDefenderFileData.FileInfoEncryptionStrength);
                    commandsql.Parameters.AddWithValue("@FileInfoDisplayName", parsedMetaDefenderFileData.FileInfoDisplayName);
                    commandsql.Parameters.AddWithValue("@FiletypeInfoFinalVerdict", parsedMetaDefenderFileData.FiletypeInfoFinalVerdict);
                    commandsql.Parameters.AddWithValue("@FiletypeInfoVersion", parsedMetaDefenderFileData.FiletypeInfoVersion);
                    commandsql.Parameters.AddWithValue("@AigcdInfoFinalVerdict", parsedMetaDefenderFileData.AigcdInfoFinalVerdict);
                    commandsql.Parameters.AddWithValue("@AigcdInfoResultTemplateHash", parsedMetaDefenderFileData.AigcdInfoResultTemplateHash);
                    commandsql.Parameters.AddWithValue("@AigcdInfoRetried", parsedMetaDefenderFileData.AigcdInfoRetried);
                    commandsql.Parameters.AddWithValue("@SbomInfoErrCode", parsedMetaDefenderFileData.SbomInfoErrCode);
                    commandsql.Parameters.AddWithValue("@SbomInfoErrDetails", parsedMetaDefenderFileData.SbomInfoErrDetails);
                    commandsql.Parameters.AddWithValue("@RestVersion", parsedMetaDefenderFileData.RestVersion);
                    commandsql.Parameters.AddWithValue("@ProcessingRegion", parsedMetaDefenderFileData.ProcessingRegion);
                    commandsql.Parameters.AddWithValue("@ShareFile", parsedMetaDefenderFileData.ShareFile);
                    commandsql.Parameters.AddWithValue("@PrivateProcessing", parsedMetaDefenderFileData.PrivateProcessing);

                    long? result = (long?)await commandsql.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return exec;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);

                    _logger.LogInformation("Данные успешно добавлены в таблицу  MetaDefenderFile", DateTime.UtcNow.ToString());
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
