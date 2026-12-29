using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.InsertRequests.InsertGeneralSourceTables;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.Extensions;

namespace Threat_detector.DataBase.SelectRequest.ContainsRequest
{
    public class ContainsDomains
    {
        private readonly ILogger<ContainsDomains> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSQlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "containsdomains";
        private bool _chekedIndex = false;

        public ContainsDomains(ILogger<ContainsDomains> logger, DBPath dbPath, PoolSQLite poolSQlite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dbPath;
            _poolSQlite = poolSQlite;
            _factoryClassCommands = factoryClassCommands;

            Task.Run(async () => await Inithializate().ConfigureAwait(false));
        }

        public async Task Inithializate()
        {
            if (_chekedIndex) return;

            if (_chekedIndex == false)
            {
                await CreateIndex();
                bool result = await IndexTests();
                _chekedIndex = result;
            }
        }

        public async Task<bool> SelectMethod(string domain, CancellationToken cancellation)
        {
            if (string.IsNullOrEmpty(domain))
                return false;

            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection))
                { 
                    commandsql.Parameters.AddWithValue("@DomainName", domain.FormatedString());
                    var result = await commandsql.ExecuteNonQueryAsync().ConfigureAwait(false);
                    string stringresult = Convert.ToString(result) ?? string.Empty;

                    if (stringresult != string.Empty && stringresult != "")
                    {
                        return true;
                    }
                    else
                        return false;
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }

        public async Task CreateIndex()
        {
            SQLiteConnection connection = null;
            try
            { 
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = """CREATE INDEX IF NOT EXISTS IX_DomainGeneral on DomainGeneral(DomainName)""";
                await using (SQLiteCommand sqlitecommand = new SQLiteCommand(command, connection))
                {
                    await sqlitecommand.ExecuteNonQueryAsync().ConfigureAwait(false);
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }

        public async Task<bool> IndexTests()
        {
            SQLiteConnection connection = null;
            try
            {
                connection = await _poolSQlite.ConnectionOpen().ConfigureAwait(false);

                string command = """SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'IX_DomainGeneral' AND tbl_name = 'DomainGeneral'""";

                await using (SQLiteCommand sqlitecommand = new SQLiteCommand(command, connection))
                { 
                    int result = Convert.ToInt32(await sqlitecommand.ExecuteScalarAsync().ConfigureAwait(false));
                    bool exec = result > 0;  

                    if (exec)
                    {
                        _logger.LogInformation("Индекс IX_DomainGeneral существует в таблице DomainGeneral", DateTime.UtcNow.ToString());
                        return true;
                    }
                    else
                    {
                        _logger.LogWarning("Индекс IX_DomainGeneral не существует в таблице DomainGeneral", DateTime.UtcNow.ToString());
                        return false;
                    }
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (TaskCanceledException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return false;
            }
            finally
            {
                if (connection != null)
                    _poolSQlite.ConnectionClose(connection);
            }
        }
    }
}
