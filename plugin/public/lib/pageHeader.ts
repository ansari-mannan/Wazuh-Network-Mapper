/** The height of the dashboard's fixed header: what the page leaves free at its top. */
export const fixedHeaderHeight = (): string => window.getComputedStyle(document.body).paddingTop || '0px';
