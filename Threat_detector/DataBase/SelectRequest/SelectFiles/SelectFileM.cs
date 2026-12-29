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
using Threat_detector.Models.ParsingFile;

namespace Threat_detector.DataBase.SelectRequest.SelectFiles
{
    public class SelectFileM
    {
        private readonly ILogger<SelectFileM> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selectfilem";

        public SelectFileM(ILogger<SelectFileM> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedMetaDefenderFileData> SelectMethod(long? id, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            try
            {
                if (id == null || id <= 0)
                    return new ParsedMetaDefenderFileData();

                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    commandsql.Parameters.AddWithValue("@Id", id);

                    var result = await commandsql.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        var data = new ParsedMetaDefenderFileData
                        {
                            DataId = result["DataId"] != DBNull.Value ? result["DataId"].ToString() ?? string.Empty : string.Empty,
                            FileId = result["FileId"] != DBNull.Value ? result["FileId"].ToString() ?? string.Empty : string.Empty,
                            Sha256 = result["Sha256"] != DBNull.Value ? result["Sha256"].ToString() ?? string.Empty : string.Empty,
                            Sha1 = result["Sha1"] != DBNull.Value ? result["Sha1"].ToString() ?? string.Empty : string.Empty,
                            Status = result["Status"] != DBNull.Value ? result["Status"].ToString() ?? string.Empty : string.Empty,
                            InQueue = result["InQueue"] != DBNull.Value ? Convert.ToInt32(result["InQueue"]) : 0,
                            QueuePriority = result["QueuePriority"] != DBNull.Value ? result["QueuePriority"].ToString() ?? string.Empty : string.Empty,
                            Sandbox = result["Sandbox"] != DBNull.Value ? Convert.ToBoolean(result["Sandbox"]) : false,
                            Stored = result["Stored"] != DBNull.Value ? Convert.ToBoolean(result["Stored"]) : false,
                            ProcessProgressPercentage = result["ProcessProgressPercentage"] != DBNull.Value ? Convert.ToInt32(result["ProcessProgressPercentage"]) : 0,
                            ProcessResult = result["ProcessResult"] != DBNull.Value ? result["ProcessResult"].ToString() ?? string.Empty : string.Empty,
                            ProcessBlockedReason = result["ProcessBlockedReason"] != DBNull.Value ? result["ProcessBlockedReason"].ToString() ?? string.Empty : string.Empty,
                            ProcessProfile = result["ProcessProfile"] != DBNull.Value ? result["ProcessProfile"].ToString() ?? string.Empty : string.Empty,
                            ScanResultsStartTime = result["ScanResultsStartTime"] != DBNull.Value ? result["ScanResultsStartTime"].ToString() ?? string.Empty : string.Empty,
                            ScanResultsTotalTime = result["ScanResultsTotalTime"] != DBNull.Value ? Convert.ToInt32(result["ScanResultsTotalTime"]) : 0,
                            ScanResultsTotalAvs = result["ScanResultsTotalAvs"] != DBNull.Value ? Convert.ToInt32(result["ScanResultsTotalAvs"]) : 0,
                            ScanResultsTotalDetectedAvs = result["ScanResultsTotalDetectedAvs"] != DBNull.Value ? Convert.ToInt32(result["ScanResultsTotalDetectedAvs"]) : 0,
                            ScanResultsProgressPercentage = result["ScanResultsProgressPercentage"] != DBNull.Value ? Convert.ToInt32(result["ScanResultsProgressPercentage"]) : 0,
                            ScanAllResultA = result["ScanAllResultA"] != DBNull.Value ? result["ScanAllResultA"].ToString() ?? string.Empty : string.Empty,
                            CurrentAvResultA = result["CurrentAvResultA"] != DBNull.Value ? result["CurrentAvResultA"].ToString() ?? string.Empty : string.Empty,
                            FileSize = result["FileSize"] != DBNull.Value ? Convert.ToInt64(result["FileSize"]) : 0,
                            UploadTimestamp = result["UploadTimestamp"] != DBNull.Value ? result["UploadTimestamp"].ToString() ?? string.Empty : string.Empty,
                            FileInfoMd5 = result["FileInfoMd5"] != DBNull.Value ? result["FileInfoMd5"].ToString() ?? string.Empty : string.Empty,
                            FileInfoFileType = result["FileInfoFileType"] != DBNull.Value ? result["FileInfoFileType"].ToString() ?? string.Empty : string.Empty,
                            FileInfoFileTypeCategory = result["FileInfoFileTypeCategory"] != DBNull.Value ? result["FileInfoFileTypeCategory"].ToString() ?? string.Empty : string.Empty,
                            FileInfoFileTypeDescription = result["FileInfoFileTypeDescription"] != DBNull.Value ? result["FileInfoFileTypeDescription"].ToString() ?? string.Empty : string.Empty,
                            FileInfoFileTypeExtension = result["FileInfoFileTypeExtension"] != DBNull.Value ? result["FileInfoFileTypeExtension"].ToString() ?? string.Empty : string.Empty,
                            FileInfoEncryptionStrength = result["FileInfoEncryptionStrength"] != DBNull.Value ? result["FileInfoEncryptionStrength"].ToString() ?? string.Empty : string.Empty,
                            FileInfoDisplayName = result["FileInfoDisplayName"] != DBNull.Value ? result["FileInfoDisplayName"].ToString() ?? string.Empty : string.Empty,
                            FiletypeInfoFinalVerdict = result["FiletypeInfoFinalVerdict"] != DBNull.Value ? result["FiletypeInfoFinalVerdict"].ToString() ?? string.Empty : string.Empty,
                            FiletypeInfoVersion = result["FiletypeInfoVersion"] != DBNull.Value ? Convert.ToInt32(result["FiletypeInfoVersion"]) : 0,
                            AigcdInfoFinalVerdict = result["AigcdInfoFinalVerdict"] != DBNull.Value ? result["AigcdInfoFinalVerdict"].ToString() ?? string.Empty : string.Empty,
                            AigcdInfoResultTemplateHash = result["AigcdInfoResultTemplateHash"] != DBNull.Value ? result["AigcdInfoResultTemplateHash"].ToString() ?? string.Empty : string.Empty,
                            AigcdInfoRetried = result["AigcdInfoRetried"] != DBNull.Value ? Convert.ToInt32(result["AigcdInfoRetried"]) : 0,
                            SbomInfoErrCode = result["SbomInfoErrCode"] != DBNull.Value ? Convert.ToInt32(result["SbomInfoErrCode"]) : 0,
                            SbomInfoErrDetails = result["SbomInfoErrDetails"] != DBNull.Value ? result["SbomInfoErrDetails"].ToString() ?? string.Empty : string.Empty,
                            RestVersion = result["RestVersion"] != DBNull.Value ? result["RestVersion"].ToString() ?? string.Empty : string.Empty,
                            ProcessingRegion = result["ProcessingRegion"] != DBNull.Value ? result["ProcessingRegion"].ToString() ?? string.Empty : string.Empty,
                            ShareFile = result["ShareFile"] != DBNull.Value ? Convert.ToInt32(result["ShareFile"]) : 0,
                            PrivateProcessing = result["PrivateProcessing"] != DBNull.Value ? Convert.ToInt32(result["PrivateProcessing"]) : 0
                        };
                        return data;
                    }
                }
                return new ParsedMetaDefenderFileData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedMetaDefenderFileData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
