using DataMasker;
 
if (args.Length == 1 && args[0] == "--test")
{
    new MaskerTests().Run();
    return;
}
 
var app = new MaskerCLI();
app.Run(args);
 
