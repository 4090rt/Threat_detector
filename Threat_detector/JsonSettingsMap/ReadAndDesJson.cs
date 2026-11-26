using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataModelJson;

namespace Threat_detector.JsonSettingsMap
{
    public static class ReadAndDesJson
    {
        private const string filename = "appSettings.json";
        private static readonly ConcurrentDictionary<Type, object> _cache = new ConcurrentDictionary<Type, object>();

        public static async Task<T> JsonCache<T>() where T : new()
        {
            if (_cache.TryGetValue(typeof(T), out var cached) && cached != null)
                return (T)cached;

            T result;
            try
            {
                var readedFile = await System.IO.File.ReadAllTextAsync(filename).ConfigureAwait(false);
                result = JsonSerializer.Deserialize<T>(readedFile);
            }
            catch (Exception ex)
            {
                throw new InvalidDataException($"Не удалось прочитать/десериализовать {filename}");
            }

            _cache[typeof(T)] = result;
            return result;
        }
        public static void ResetCache() => _cache.Clear();
    }
}
