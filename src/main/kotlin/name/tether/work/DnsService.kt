package name.tether.work

import java.util.*
import javax.naming.NamingException
import javax.naming.directory.InitialDirContext

object DnsService {

    /**
     * Looks up TXT records for a given hostname.
     * Returns a list of record values with surrounding quotes stripped.
     */
    fun lookupTxtRecords(hostname: String): List<String> {
        return try {
            val env = Hashtable<String, String>()
            env["java.naming.factory.initial"] = "com.sun.jndi.dns.DnsContextFactory"
            val ctx = InitialDirContext(env)
            val attrs = ctx.getAttributes(hostname, arrayOf("TXT"))
            val txtAttr = attrs.get("TXT") ?: run {
                println("🔍 DNS: No TXT attribute found for $hostname")
                return emptyList()
            }
            val records = (0 until txtAttr.size()).map { i ->
                val raw = txtAttr.get(i).toString()
                // JNDI can return TXT records with surrounding quotes, or as
                // multiple quoted segments for long records (e.g. "part1" "part2").
                // Strip all quotes and join segments together.
                val cleaned = raw.replace("\"", "").trim()
                println("🔍 DNS: $hostname TXT[$i] raw=[$raw] cleaned=[$cleaned]")
                cleaned
            }
            records
        } catch (e: NamingException) {
            println("🔍 DNS: NamingException for $hostname: ${e.message}")
            emptyList()
        } catch (e: Exception) {
            println("🔍 DNS: Exception for $hostname: ${e::class.simpleName}: ${e.message}")
            emptyList()
        }
    }

    /**
     * Checks whether the expected tether verification TXT record exists.
     * Looks for a TXT record on `_tether.<domain>` with value `tether-verify=<token>`.
     */
    fun verifyDomainOwnership(domain: String, verificationToken: String): Boolean {
        val host = "_tether.$domain"
        val expectedValue = "tether-verify=$verificationToken"
        val records = lookupTxtRecords(host)
        println("🔍 DNS verify: host=$host expected=[$expectedValue] found=${records.size} records")
        for (record in records) {
            println("🔍 DNS verify: comparing [$record] == [$expectedValue] → ${record.equals(expectedValue, ignoreCase = true)}")
        }
        return records.any { it.equals(expectedValue, ignoreCase = true) }
    }
}
