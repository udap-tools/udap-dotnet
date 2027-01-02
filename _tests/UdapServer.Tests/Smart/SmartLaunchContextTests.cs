#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Udap.Server.Smart;

namespace UdapServer.Tests.Smart;

public class SmartLaunchContextTests
{
    [Theory]
    [InlineData("launch/patient")]
    [InlineData("patient/*.read")]
    [InlineData("patient/Observation.rs")]
    [InlineData("openid user/*.read patient/Observation.rs")]
    public void NeedsPatient_PatientLevelScope_IsTrue(string scopes)
    {
        SmartLaunchContext.NeedsPatient(scopes.Split(' ')).ShouldBeTrue();
    }

    [Theory]
    [InlineData("openid fhirUser offline_access")]
    [InlineData("user/Patient.rs system/Patient.rs")]
    [InlineData("launch")]
    [InlineData("launch/encounter")]
    [InlineData("patient")]
    [InlineData("Patient/Observation.rs")]
    [InlineData("LAUNCH/PATIENT")]
    public void NeedsPatient_NoPatientLevelScope_IsFalse(string scopes)
    {
        SmartLaunchContext.NeedsPatient(scopes.Split(' ')).ShouldBeFalse();
    }

    [Fact]
    public void NeedsPatient_NoScopes_IsFalse()
    {
        SmartLaunchContext.NeedsPatient([]).ShouldBeFalse();
    }

    [Theory]
    [InlineData("1")]
    [InlineData("example-1.A")]
    [InlineData("f81d4fae-7dec-11d0-a765-00a0c91e6bf6")]
    public void IsFhirId_LettersDigitsDashAndDot_IsTrue(string value)
    {
        SmartLaunchContext.IsFhirId(value).ShouldBeTrue();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("two words")]
    [InlineData("Patient/123")]
    [InlineData("under_score")]
    [InlineData("123\r\nX-Injected: 1")]
    [InlineData("123\n")]
    [InlineData("\u00e9")]
    [InlineData("\u0661")]
    public void IsFhirId_AnythingElse_IsFalse(string? value)
    {
        SmartLaunchContext.IsFhirId(value).ShouldBeFalse();
    }

    [Theory]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public void IsFhirId_AllowsAtMost64Characters(int length, bool expected)
    {
        SmartLaunchContext.IsFhirId(new string('a', length)).ShouldBe(expected);
    }
}
