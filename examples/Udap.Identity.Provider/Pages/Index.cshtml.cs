using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Udap.Identity.Provider.Pages.Home;

[AllowAnonymous]
public class Index : PageModel
{
    public void OnGet()
    {
    }
}