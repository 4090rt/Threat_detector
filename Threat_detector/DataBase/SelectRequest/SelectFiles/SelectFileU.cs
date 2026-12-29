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
    public class SelectFileU
    {
        private readonly ILogger<SelectFileU> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "selectfileu";

        public SelectFileU(ILogger<SelectFileU> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<ParsedUrlhausFileData> SelectMethod(long? id, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            try
            {
                if (id == null || id <= 0)
                    return new ParsedUrlhausFileData();

                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                {
                    commandsql.Parameters.AddWithValue("@Id", id);

                    var result = await commandsql.ExecuteReaderAsync().ConfigureAwait(false);

                    if (await result.ReadAsync())
                    {
                        var data = new ParsedUrlhausFileData
                        {
                            QueryStatus = result["QueryStatus"] != DBNull.Value ? result["QueryStatus"].ToString() ?? string.Empty : string.Empty,
                            Md5Hash = result["Md5Hash"] != DBNull.Value ? result["Md5Hash"].ToString() ?? string.Empty : string.Empty,
                            Sha256Hash = result["Sha256Hash"] != DBNull.Value ? result["Sha256Hash"].ToString() ?? string.Empty : string.Empty,
                            FileType = result["FileType"] != DBNull.Value ? result["FileType"].ToString() ?? string.Empty : string.Empty,
                            FileSize = result["FileSize"] != DBNull.Value ? result["FileSize"].ToString() ?? string.Empty : string.Empty,
                            Signature = result["Signature"] != DBNull.Value ? result["Signature"].ToString() ?? string.Empty : string.Empty,
                            FirstSeen = result["FirstSeen"] != DBNull.Value ? result["FirstSeen"].ToString() ?? string.Empty : string.Empty,
                            LastSeen = result["LastSeen"] != DBNull.Value ? result["LastSeen"].ToString() ?? string.Empty : string.Empty,
                            UrlCount = result["UrlCount"] != DBNull.Value ? result["UrlCount"].ToString() ?? string.Empty : string.Empty,
                            UrlhausDownload = result["UrlhausDownload"] != DBNull.Value ? result["UrlhausDownload"].ToString() ?? string.Empty : string.Empty,
                            VirusTotal = result["VirusTotal"] != DBNull.Value ? result["VirusTotal"].ToString() ?? string.Empty : string.Empty,
                            Imphash = result["Imphash"] != DBNull.Value ? result["Imphash"].ToString() ?? string.Empty : string.Empty,
                            Ssdeep = result["Ssdeep"] != DBNull.Value ? result["Ssdeep"].ToString() ?? string.Empty : string.Empty,
                            Tlsh = result["Tlsh"] != DBNull.Value ? result["Tlsh"].ToString() ?? string.Empty : string.Empty,
                            Magika = result["Magika"] != DBNull.Value ? result["Magika"].ToString() ?? string.Empty : string.Empty,
                            Urls = result["Urls"] != DBNull.Value ? JsonSerializer.Deserialize<List<string>>(result["Urls"].ToString() ?? "[]") ?? new List<string>() : new List<string>()
                        };
                        return data;
                    }
                }
                return new ParsedUrlhausFileData();
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausFileData();
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausFileData();
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausFileData();
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return new ParsedUrlhausFileData();
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
