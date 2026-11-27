using System.Collections;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using Omegamon.Core;
using Omegamon.Digivice.Services;

namespace Omegamon.Digivice.ViewModels;

public enum ConnectionGrouping { None, App, Destination, Address, Owner, Country, Port, Verdict, Direction, Kind, Origin, Reason }

public enum CrestKind { User, Corporate, Baseline }

public sealed class ConnectionGroupKey(ConnectionGrouping mode) : IValueConverter
{
    public ConnectionGrouping Mode { get; } = mode;

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        ConnectionEvent e => KeyOf(Mode, e.AppName, e.Fqdn, e.RemoteAddress, e.Direction == Direction.Outbound ? e.RemotePort : e.LocalPort, e.Intel, e.Verdict, e.Direction),
        PendingFlow p => KeyOf(Mode, p.AppName, p.Fqdn, p.RemoteAddress, p.Direction == Direction.Outbound ? p.RemotePort : p.LocalPort, p.Intel, null, p.Direction),
        CrestRow c => Mode switch
        {
            ConnectionGrouping.Kind => c.Kind,
            ConnectionGrouping.Origin => c.Model.IsBaseline ? "" : c.Model.Source,
            ConnectionGrouping.App => c.App,
            ConnectionGrouping.Destination => c.Host,
            ConnectionGrouping.Verdict => c.Verdict,
            ConnectionGrouping.Direction => c.Direction,
            _ => ""
        },
        ActivityRow a => Mode == ConnectionGrouping.Reason ? a.Model.Reason : KeyOf(Mode, a.App, a.Model.Fqdn, a.Model.RemoteAddress, a.Port, a.Intel, a.Verdict, a.Direction),
        _ => ""
    };

    public static object KeyOf(ConnectionGrouping mode, string? app, string? fqdn, string remote, int port, IpIntel? intel, Verdict? verdict, Direction direction) => mode switch
    {
        ConnectionGrouping.App => app ?? "",
        ConnectionGrouping.Destination => string.IsNullOrEmpty(fqdn) ? remote : fqdn,
        ConnectionGrouping.Address => remote,
        ConnectionGrouping.Owner => intel?.AsnOrg is { Length: > 0 } org ? (intel.Asn is { } a ? $"{org} · AS{a}" : org) : intel?.Asn is { } asn ? $"AS{asn}" : "",
        ConnectionGrouping.Country => intel?.CountryCode is { Length: > 0 } cc ? (intel.Country is { Length: > 0 } name ? $"{cc} · {name}" : cc) : "",
        ConnectionGrouping.Port => port,
        ConnectionGrouping.Verdict => verdict is { } v ? v : "",
        ConnectionGrouping.Direction => direction,
        _ => ""
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class GroupNameComparer : IComparer
{
    public static readonly GroupNameComparer Instance = new();

    public int Compare(object? x, object? y)
    {
        var a = (x as CollectionViewGroup)?.Name;
        var b = (y as CollectionViewGroup)?.Name;
        var ea = IsEmpty(a);
        var eb = IsEmpty(b);
        if (ea || eb) return ea == eb ? 0 : ea ? 1 : -1;
        return (a, b) switch
        {
            (int i, int j) => i.CompareTo(j),
            (Enum i, Enum j) => System.Convert.ToInt32(i).CompareTo(System.Convert.ToInt32(j)),
            _ => string.Compare(a!.ToString(), b!.ToString(), StringComparison.OrdinalIgnoreCase)
        };
    }

    private static bool IsEmpty(object? o) => o == null || o is string { Length: 0 };
}

public sealed class GroupLabelConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => Label(value);

    public static string Label(object? value) => value switch
    {
        null or "" => UiResources.T("Group.Unknown"),
        Verdict v => UiResources.T("Verdict." + v),
        Direction d => UiResources.T("Direction." + d),
        CrestKind k => UiResources.T("Crest.Group" + k),
        CrestSource s => UiResources.T("Source." + s),
        ActivityReason r => UiResources.T("Reason." + r),
        _ => value.ToString() ?? ""
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class GroupExpandedConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object? parameter, CultureInfo culture)
    {
        var collapsed = values.Length > 1 && values[1] is GroupedList vm && vm.IsCollapsed(values[0]);
        return parameter as string == "glyph" ? collapsed ? "" : "" : collapsed ? Visibility.Collapsed : Visibility.Visible;
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object? parameter, CultureInfo culture) => [];
}

public sealed class GroupVerdictCountConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object? parameter, CultureInfo culture)
    {
        var n = values.Length > 1 && values[1] is GroupedList vm && Enum.TryParse<Verdict>(parameter as string, out var wanted) ? vm.CountOf(values[0], wanted) : 0;
        if (targetType == typeof(Visibility)) return n > 0 ? Visibility.Visible : Visibility.Collapsed;
        return n.ToString("N0", CultureInfo.CurrentCulture);
    }

    public object[] ConvertBack(object value, Type[] targetTypes, object? parameter, CultureInfo culture) => [];
}
