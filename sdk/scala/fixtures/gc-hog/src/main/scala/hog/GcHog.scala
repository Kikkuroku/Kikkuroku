package hog

import scala.scalajs.wit
import scala.scalajs.wit.{Ok, Result}
import scala.scalajs.wit.annotation.{WitExport, WitName, WitScope}

import kikkuroku.exports.kikkuroku.extension.plugin.{ExtensionPoint, Metadata}
import kikkuroku.exports.kikkuroku.extension.profile_validator.{ValueCheck, Violation}
import kikkuroku.kikkuroku.extension.types.Failure

/** Keeps as many MiB alive on its garbage-collected heap as the value says, then passes it. */
object GcHog {

  private val MiB = 1 << 20

  @WitExport(WitScope("kikkuroku", "extension", "plugin", "0.1.0"), "describe")
  def describe(): Metadata =
    Metadata("gc-hog", "1.0.0", Array(ExtensionPoint.ProfileValidator), wit.None, wit.None, Array.empty)

  @WitExport(WitScope("kikkuroku", "extension", "profile-validator", "0.1.0"), "check-value")
  def checkValue(@WitName("check") check: ValueCheck): Result[wit.Option[Violation], Failure] = {
    val kept = List.fill(check.value.toInt)(new Array[Byte](MiB))
    val held = kept.map(_.length.toLong).sum
    new Ok(if (held == check.value.toLong * MiB) wit.None else wit.Some(Violation("lost", Array.empty)))
  }
}
