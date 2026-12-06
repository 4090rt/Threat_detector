using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.DbPathClass;

namespace Threat_detector.DataBase.PoolConnection
{
    public class PoolSQLite
    {
        private readonly ILogger<PoolSQLite> _logger;
        private readonly object Lock = new object();
        private readonly Stack<SQLiteConnection> _aviable = new Stack<SQLiteConnection>();
        private readonly List<SQLiteConnection> _inUse = new List<SQLiteConnection>();
        private readonly int _macC = 10;
        private readonly DBPath _dbPathClass;

        public PoolSQLite(ILogger<PoolSQLite> logger, DBPath dbPathClass)
        {
            _logger = logger;
            _dbPathClass = dbPathClass;
        }

        public SQLiteConnection CreateConnection()
        {
            SQLiteConnection connection = null;
            try
            {
                string path = _dbPathClass.MethodPath();
                if (!string.IsNullOrEmpty(path))
                connection = new SQLiteConnection($"Data source:{path}Busy Timeout=5000");

                using (SQLiteCommand sQLiteCommand = new SQLiteCommand("PRAGMA busy_timeout = 5000;", connection))
                {
                    sQLiteCommand.ExecuteNonQueryAsync();
                }

                return connection;
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                throw;
            }
        }

        public async Task<SQLiteConnection> ConnectionOpen()
        {
            try
            {
                lock (Lock)
                {
                    SQLiteConnection connection = null;

                    if (_aviable == null)
                        connection = CreateConnection();
                    else if (_aviable.Count > 0)
                    {
                        connection = _aviable.Pop();

                        if (connection.State != System.Data.ConnectionState.Open)
                        {
                            connection.Dispose();
                            connection = CreateConnection();
                        }
                    }
                    else if (_aviable?.Count + _inUse?.Count < _macC)
                    {
                        connection = CreateConnection();
                    }
                    else
                    {
                        throw new Exception("Пулл SQL  соединений занят");
                    }
                    _inUse?.Add(connection);
                    return connection;
                }
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                throw;
            }
        }

        public async Task ConnectionClose(SQLiteConnection connection)
        {
            try
            {
                lock (Lock)
                {
                    if (connection == null)
                        return;
                    else if (_inUse.Contains(connection))
                    {
                        _inUse.Remove(connection);

                        if (connection.State == System.Data.ConnectionState.Open)
                            _aviable.Push(connection);
                        else
                            connection.Dispose();
                    }
                    else
                    {
                        throw new Exception("Соединение не найдено");
                    }
                }
            }
            catch (SQLiteException ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                throw;
            }
        }
    }
}
