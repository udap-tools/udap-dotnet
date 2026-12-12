#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Proxy.Server;
using Xunit;

namespace Udap.Idi.Patient.Match.Tests;

public class FhirIdsTests
{
    [Theory]
    [InlineData("fhirlabs_open", "fhirlabs-open")]
    [InlineData("already-valid.id-1", "already-valid.id-1")]
    [InlineData("has space/and:colon", "has-space-and-colon")]
    [InlineData("", "")]
    [InlineData(null, null)]
    public void ToFhirId_ReplacesCharactersAFhirIdDoesNotAllow(string? id, string? expected)
    {
        Assert.Equal(expected, FhirIds.ToFhirId(id));
    }

    [Fact]
    public void ToFhirId_CutsToSixtyFourCharacters()
    {
        Assert.Equal(new string('a', 64), FhirIds.ToFhirId(new string('a', 70)));
    }
}
