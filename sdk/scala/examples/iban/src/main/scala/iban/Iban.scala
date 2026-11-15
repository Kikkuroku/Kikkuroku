package iban

import scala.scalajs.wit
import scala.scalajs.wit.{Ok, Result}
import scala.scalajs.wit.annotation.{WitExport, WitName, WitScope}

import kikkuroku.exports.kikkuroku.extension.plugin.{ExtensionPoint, Metadata}
import kikkuroku.exports.kikkuroku.extension.profile_validator.{ValueCheck, Violation}
import kikkuroku.kikkuroku.extension.types.Failure

/** A profile validator accepting International Bank Account Numbers (ISO 13616): the check
  * digits must hold, and each use may name the countries it takes (`countries`, e.g. `PL,DE`).
  */
object Iban {

  /** The message key of the refusal, which the realm's texts translate. */
  private val InvalidIban = "invalidIban"
  private val CountriesSetting = "countries"
  private val UsageSchema =
    """{"type":"object","properties":{"countries":{"type":"string",""" +
      """"description":"Country codes taken, comma-separated, e.g. PL,DE; any when unset"}},""" +
      """"additionalProperties":false}"""

  private val MinLength = 15
  private val MaxLength = 34
  private val Modulus = 97

  @WitExport(WitScope("kikkuroku", "extension", "plugin", "0.1.0"), "describe")
  def describe(): Metadata =
    Metadata(
      "iban",
      "1.0.0",
      Array(ExtensionPoint.ProfileValidator),
      wit.None,
      wit.Some(UsageSchema),
      Array.empty
    )

  @WitExport(WitScope("kikkuroku", "extension", "profile-validator", "0.1.0"), "check-value")
  def checkValue(@WitName("check") check: ValueCheck): Result[wit.Option[Violation], Failure] = {
    val iban = check.value.filterNot(_.isWhitespace).toUpperCase
    val countries = check.settings
      .find(_._1 == CountriesSetting)
      .map(_._2.split(',').map(_.trim.toUpperCase).filter(_.nonEmpty).toSet)
    val refused = wit.Some(Violation(InvalidIban, Array(check.value)))
    if (wellFormed(iban) && countries.forall(_.contains(iban.take(2))) && checksumHolds(iban))
      new Ok(wit.None)
    else new Ok(refused)
  }

  /** Two letters of a country, two check digits, then letters and digits. */
  private def wellFormed(iban: String): Boolean =
    iban.length >= MinLength && iban.length <= MaxLength &&
      iban.take(2).forall(c => c >= 'A' && c <= 'Z') &&
      iban.slice(2, 4).forall(_.isDigit) &&
      iban.forall(c => c.isDigit || (c >= 'A' && c <= 'Z'))

  /** ISO 7064 MOD 97-10: the country and check digits moved to the end, letters as numbers
    * from 10, the whole number leaves 1 when divided by 97.
    */
  private def checksumHolds(iban: String): Boolean = {
    val digits = (iban.drop(4) + iban.take(4)).flatMap { c =>
      if (c.isDigit) c.toString else (c - 'A' + 10).toString
    }
    digits.foldLeft(0)((rest, digit) => (rest * 10 + (digit - '0')) % Modulus) == 1
  }
}
