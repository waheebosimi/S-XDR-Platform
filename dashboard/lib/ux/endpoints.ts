export function endpointNameOf(item: any): string {
    return String(
        item?.agent ||
        item?.agent_name ||
        item?.name ||
        item?.id ||
        item?.hostname ||
        ""
    ).trim();
}

export function endpointIpOf(item: any): string {
    return String(
        item?.ip ||
        item?.ip_address ||
        item?.address ||
        item?.agent_ip ||
        ""
    ).trim();
}