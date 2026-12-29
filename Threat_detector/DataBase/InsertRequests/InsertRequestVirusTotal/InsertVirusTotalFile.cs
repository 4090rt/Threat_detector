using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text;
using System.Text.Json;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal
{
    public class InsertVirusTotalFile
    {
        private readonly ILogger<InsertVirusTotalFile> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertvirustotalfile";

        public InsertVirusTotalFile(ILogger<InsertVirusTotalFile> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedVirusTotalFileData parsedVirusTotalFileData, CancellationToken cancellationToken)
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
                    commandsql.Parameters.AddWithValue("@FileId", parsedVirusTotalFileData.FileId);
                    commandsql.Parameters.AddWithValue("@FileTypeName", parsedVirusTotalFileData.FileTypeName);
                    commandsql.Parameters.AddWithValue("@Md5", parsedVirusTotalFileData.Md5);
                    commandsql.Parameters.AddWithValue("@Sha1", parsedVirusTotalFileData.Sha1);
                    commandsql.Parameters.AddWithValue("@Sha256", parsedVirusTotalFileData.Sha256);
                    commandsql.Parameters.AddWithValue("@Ssdeep", parsedVirusTotalFileData.Ssdeep);
                    commandsql.Parameters.AddWithValue("@Tlsh", parsedVirusTotalFileData.Tlsh);
                    commandsql.Parameters.AddWithValue("@Reputation", parsedVirusTotalFileData.Reputation);
                    commandsql.Parameters.AddWithValue("@FileSize", parsedVirusTotalFileData.FileSize);
                    commandsql.Parameters.AddWithValue("@FileType", parsedVirusTotalFileData.FileType);
                    commandsql.Parameters.AddWithValue("@FileTypeDescription", parsedVirusTotalFileData.FileTypeDescription);
                    commandsql.Parameters.AddWithValue("@Magic", parsedVirusTotalFileData.Magic);
                    commandsql.Parameters.AddWithValue("@FirstSubmissionDate", parsedVirusTotalFileData.FirstSubmissionDate);
                    commandsql.Parameters.AddWithValue("@LastSubmissionDate", parsedVirusTotalFileData.LastSubmissionDate);
                    commandsql.Parameters.AddWithValue("@LastAnalysisDate", parsedVirusTotalFileData.LastAnalysisDate);
                    commandsql.Parameters.AddWithValue("@LastModificationDate", parsedVirusTotalFileData.LastModificationDate);
                    commandsql.Parameters.AddWithValue("@TimesSubmitted", parsedVirusTotalFileData.TimesSubmitted);
                    commandsql.Parameters.AddWithValue("@MaliciousCount", parsedVirusTotalFileData.MaliciousCount);
                    commandsql.Parameters.AddWithValue("@SuspiciousCount", parsedVirusTotalFileData.SuspiciousCount);
                    commandsql.Parameters.AddWithValue("@UndetectedCount", parsedVirusTotalFileData.UndetectedCount);
                    commandsql.Parameters.AddWithValue("@HarmlessCount", parsedVirusTotalFileData.HarmlessCount);
                    commandsql.Parameters.AddWithValue("@TimeoutCount", parsedVirusTotalFileData.TimeoutCount);
                    commandsql.Parameters.AddWithValue("@TotalVotesHarmless", parsedVirusTotalFileData.TotalVotesHarmless);
                    commandsql.Parameters.AddWithValue("@TotalVotesMalicious", parsedVirusTotalFileData.TotalVotesMalicious);
                    commandsql.Parameters.AddWithValue("@Categories", JsonSerializer.Serialize(parsedVirusTotalFileData.Categories));
                    commandsql.Parameters.AddWithValue("@Tags", JsonSerializer.Serialize(parsedVirusTotalFileData.Tags));
                    commandsql.Parameters.AddWithValue("@ThreatNames", JsonSerializer.Serialize(parsedVirusTotalFileData.ThreatNames));

                    long? result = (long?)await commandsql.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return exec;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);

                    _logger.LogInformation("Данные успешно добавлены в таблицу  VirsutTotalFile", DateTime.UtcNow.ToString());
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
                {if (connection != null) await _poolSQLite.ConnectionClose(connection); if (sQLiteTransaction != null) sQLiteTransaction.Dispose(); }
                catch (Exception ex){}
            }
        }
    }
}
