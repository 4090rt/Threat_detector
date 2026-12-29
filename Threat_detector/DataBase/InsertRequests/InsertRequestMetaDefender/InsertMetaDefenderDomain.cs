using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.InsertRequests.InsertRequestVirusTotal;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender
{
    public class InsertMetaDefenderDomain
    {
        private readonly ILogger<InsertMetaDefenderDomain> _logger;
        private readonly DBPath _dBPath;
        private readonly PoolSQLite _poolSQLite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertmetadefenderdomain";

        public InsertMetaDefenderDomain(ILogger<InsertMetaDefenderDomain> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dBPath = dBPath;
            _poolSQLite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedMetaDefenderData parsedMetaDefenderData, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                if (parsedMetaDefenderData == null)
                    return 0;

                connection = await _poolSQLite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string comand = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand sqlcommand = new SQLiteCommand(comand, connection, sQLiteTransaction))
                {
                    sqlcommand.Parameters.AddWithValue("@Address", parsedMetaDefenderData.Address);
                    sqlcommand.Parameters.AddWithValue("@LookupStartTime", parsedMetaDefenderData.LookupStartTime);
                    sqlcommand.Parameters.AddWithValue("@DetectedBy", parsedMetaDefenderData.DetectedBy);
                    sqlcommand.Parameters.AddWithValue("@SourcesCount", parsedMetaDefenderData.SourcesCount);
                    sqlcommand.Parameters.AddWithValue("@BenignCount", parsedMetaDefenderData.BenignCount);
                    sqlcommand.Parameters.AddWithValue("@SourcesSummary", parsedMetaDefenderData.SourcesSummary);
                    sqlcommand.Parameters.AddWithValue("@WhoisDomainName", parsedMetaDefenderData.WhoisDomainName);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrarName", parsedMetaDefenderData.WhoisRegistrarName);
                    sqlcommand.Parameters.AddWithValue("@WhoisCreateDate", parsedMetaDefenderData.WhoisCreateDate);
                    sqlcommand.Parameters.AddWithValue("@WhoisExpireDate", parsedMetaDefenderData.WhoisExpireDate);
                    sqlcommand.Parameters.AddWithValue("@WhoisNameServers", parsedMetaDefenderData.WhoisNameServers);
                    sqlcommand.Parameters.AddWithValue("@WhoisAuditUpdateDate", parsedMetaDefenderData.WhoisAuditUpdateDate);
                    sqlcommand.Parameters.AddWithValue("@WhoisContactEmail", parsedMetaDefenderData.WhoisContactEmail);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegCreateDate", parsedMetaDefenderData.WhoisRegCreateDate);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegExpireDate", parsedMetaDefenderData.WhoisRegExpireDate);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegUpdateDate", parsedMetaDefenderData.WhoisRegUpdateDate);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantOrganization", parsedMetaDefenderData.WhoisRegistrantOrganization);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantName", parsedMetaDefenderData.WhoisRegistrantName);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantStreet", parsedMetaDefenderData.WhoisRegistrantStreet);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantCity", parsedMetaDefenderData.WhoisRegistrantCity);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantState", parsedMetaDefenderData.WhoisRegistrantState);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantPostalCode", parsedMetaDefenderData.WhoisRegistrantPostalCode);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantCountry", parsedMetaDefenderData.WhoisRegistrantCountry);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantEmail", parsedMetaDefenderData.WhoisRegistrantEmail);
                    sqlcommand.Parameters.AddWithValue("@WhoisRegistrantPhone", parsedMetaDefenderData.WhoisRegistrantPhone);

                    long result = (long)await sqlcommand.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    if (exec == 0)
                        return 0;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);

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
