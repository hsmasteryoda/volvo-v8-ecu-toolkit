#!/usr/bin/env python3
"""
swap_calcs.py — engine-swap sizing & estimate calculators for the B8444S build.

Pure functions, no GUI, unit-tested. Every formula is a textbook relation with the
constant written out so it can be checked. Defaults are prefilled for the Volvo
B8444S 4.4 V8 (4414 cc, 8 cyl, ~311 hp @ 6000) but every input is overridable.

Honest scope: these are SIZING estimates (pick a radiator / injector / pump / gear),
not a substitute for measurement. Each returns a dict incl. the assumptions used.
"""

# ---- shared fuel/air constants (US units, gasoline) ----
BTU_PER_HP_HR   = 2545.0     # 1 hp-hr = 2545 BTU
AIR_CFM_FACTOR  = 1.08       # BTU/hr per CFM per deg F  (60 * 0.075 lb/ft3 * 0.24 BTU/lb-F)
GAS_G_PER_GAL   = 2801.0     # 3785 cc/gal * 0.74 g/cc
GAS_LB_PER_GAL  = 6.17
CC_MIN_PER_LBHR = 10.5       # gasoline @ ~43.5 psi: 1 lb/hr ~= 10.5 cc/min


def radiator(hp, ambient_F=95.0, coolant_F=200.0, dT_air_F=30.0,
             waste_frac=0.30, hwy_face_fpm=1800.0, low_speed_frac=0.40):
    """Radiator & fan sizing from peak heat rejection to coolant.
    waste_frac = fraction of crank power that becomes heat to COOLANT (~0.25-0.30 at
    load; 0.30 = sizing margin). dT_air_F = air temp rise across the core.
    CORE is sized for PEAK heat at highway speed (ram air through the core at
    hwy_face_fpm). The FAN only has to cover LOW-SPEED/idle heat, which is a fraction
    (low_speed_frac, ~0.4) of peak — that's why fan CFM is far below core throughput."""
    Q = hp * BTU_PER_HP_HR * waste_frac                      # BTU/hr to coolant at peak
    core_cfm = Q / (AIR_CFM_FACTOR * max(1.0, dT_air_F))     # air the core must pass at peak
    core_in2 = core_cfm / hwy_face_fpm * 144.0               # frontal area (ram does this at speed)
    fan_cfm = core_cfm * low_speed_frac                      # fan only covers low-speed heat
    itd = coolant_F - ambient_F                              # inlet temp difference (headroom)
    return {"heat_to_coolant_BTU_hr": round(Q),
            "core_throughput_cfm_peak": round(core_cfm),
            "core_frontal_in2": round(core_in2),
            "core_frontal_note": f"~{round(core_in2)} in² (e.g. {round(core_in2**0.5)}\"×{round(core_in2**0.5)}\")",
            "fan_cfm_recommended": round(fan_cfm),
            "ITD_F": round(itd),
            "assumes": f"{int(waste_frac*100)}% of {hp}hp to coolant, {dT_air_F}F rise, core@{hwy_face_fpm}fpm ram, fan={int(low_speed_frac*100)}% of peak"}


def injectors(hp, bsfc=0.50, n=8, duty=0.85):
    """Required injector flow. bsfc lb/hp/hr (~0.50 NA gasoline, ~0.55-0.60 boosted).
    duty = max injector duty cycle to design to (0.80-0.85 safe)."""
    total = hp * bsfc
    per = total / n / duty
    return {"total_fuel_lb_hr": round(total,1),
            "per_injector_lb_hr": round(per,1),
            "per_injector_cc_min": round(per * CC_MIN_PER_LBHR),
            "assumes": f"BSFC {bsfc} lb/hp/hr, {n} inj, {int(duty*100)}% max duty"}


def fuel_pump(hp, bsfc=0.50, safety=1.30):
    """Required pump delivery. safety = headroom over peak demand (1.3 = 30%)."""
    lb_hr = hp * bsfc
    lph = lb_hr * 0.4536 / 0.74                               # lb/hr -> kg/hr -> L/hr (SG 0.74)
    return {"peak_fuel_lb_hr": round(lb_hr,1),
            "pump_lph_min": round(lph),
            "pump_lph_recommended": round(lph * safety),
            "assumes": f"BSFC {bsfc}, {int((safety-1)*100)}% headroom, SG 0.74 (at regulated pressure)"}


def airflow(disp_l=4.414, rpm=6000, ve=0.95):
    """Engine volumetric airflow (naturally aspirated). CFM = CID*RPM*VE/3456."""
    cid = disp_l * 61.024
    cfm = cid * rpm * ve / 3456.0
    return {"displacement_CID": round(cid,1),
            "airflow_cfm": round(cfm),
            "assumes": f"{disp_l}L, {rpm}rpm, VE {ve} (MAF/throttle should flow >= this)"}


def cruise_rpm(mph=70.0, axle_ratio=3.44, top_gear=0.70, tire_dia_in=24.0):
    """Engine rpm at a cruise speed. RPM = MPH*axle*gear*336 / tire_dia.
    top_gear = transmission top-gear ratio (overdrive <1.0)."""
    rpm = mph * axle_ratio * top_gear * 336.0 / tire_dia_in
    return {"cruise_rpm": round(rpm),
            "assumes": f"{mph}mph, axle {axle_ratio}, top gear {top_gear}, {tire_dia_in}\" tire"}


def mpg_live(maf_gps, afr, mph):
    """Instantaneous MPG from live MAF (g/s air), AFR, and speed — the scan-tool method.
    fuel g/s = MAF/AFR; gal/hr = fuel_g_s*3600/2801; MPG = mph/gal_hr."""
    if maf_gps <= 0 or afr <= 0:
        return {"gph": 0.0, "mpg": 0.0}
    fuel_gps = maf_gps / afr
    gph = fuel_gps * 3600.0 / GAS_G_PER_GAL
    mpg = (mph / gph) if gph > 1e-6 else 0.0
    return {"fuel_lb_hr": round(fuel_gps*3600/453.6,1),
            "gph": round(gph,2),
            "mpg": round(min(mpg,99.9),1)}


def mpg_cruise_estimate(mph=70.0, cruise_hp=30.0, bsfc=0.45):
    """Rough steady-cruise MPG from the power needed to hold speed.
    cruise_hp = road-load power at that speed (aero+roll). Lower BSFC at light
    lean-cruise load (~0.42-0.46)."""
    lb_hr = cruise_hp * bsfc
    gph = lb_hr / GAS_LB_PER_GAL
    mpg = mph / gph if gph > 1e-6 else 0.0
    return {"cruise_fuel_lb_hr": round(lb_hr,1), "gph": round(gph,2), "mpg": round(mpg,1),
            "assumes": f"{cruise_hp}hp road-load @ {mph}mph, BSFC {bsfc}"}


def lean_cruise_gain(base_afr=14.6, lean_afr=15.8):
    """Approx fuel saving from leaning steady cruise, fuel ∝ 1/AFR."""
    save = (1 - base_afr/lean_afr) * 100.0
    return {"fuel_saving_pct": round(save,1),
            "note": f"{base_afr}->{lean_afr} AFR ~= {round(save,1)}% less fuel at cruise (steady, light load only)"}


def octane_advisor(cr=10.4, aki=91):
    """Fuel-octane recommendation for a static compression ratio (pump AKI = (R+M)/2).
    Guideline bands for an iron/alu DOHC NA engine on a modern knock-controlled ECU."""
    if   cr < 9.0:  need, fuel = 87, "regular 87"
    elif cr < 10.0: need, fuel = 89, "mid 89"
    elif cr < 11.0: need, fuel = 91, "premium 91"
    elif cr < 12.0: need, fuel = 93, "premium 93"
    else:           need, fuel = 98, "race/E85"
    ok = aki >= need
    return {"compression": cr, "fuel_octane_AKI": aki, "min_recommended_AKI": need,
            "recommended_fuel": fuel, "adequate": ok,
            "note": (f"{aki} AKI is fine for {cr}:1." if ok else
                     f"{cr}:1 wants >={need} AKI; on {aki} the ECU will pull timing (lost power) — run {fuel}.")}


def boost_planner(na_hp=311, target_hp=450, iat_eff=0.85, bsfc_boost=0.55, n_inj=8, duty=0.85):
    """First-order forced-induction target: boost needed and the fuel system to feed it.
    Scales HP with intake-charge density (absolute pressure ratio) times an efficiency
    discount for charge heating/VE. OPTIMISTIC upper-bound sizing — real boost runs higher."""
    pr = (target_hp / na_hp) / max(0.5, iat_eff)       # required abs pressure ratio (density proxy)
    map_abs = 14.7 * pr
    boost = map_abs - 14.7
    inj = injectors(target_hp, bsfc=bsfc_boost, n=n_inj, duty=duty)
    pump = fuel_pump(target_hp, bsfc=bsfc_boost)
    return {"target_hp": target_hp, "pressure_ratio": round(pr,2),
            "boost_psi_approx": round(boost,1),
            "injector_cc_min_each": inj["per_injector_cc_min"],
            "pump_lph_recommended": pump["pump_lph_recommended"],
            "note": f"~{round(boost,1)} psi for {target_hp}hp (optimistic; add intercooler, drop CR, expect lower VE). "
                    f"Needs ~{inj['per_injector_cc_min']}cc inj + ~{pump['pump_lph_recommended']}LPH pump."}


# AWG ↔ circular mils (solid-copper reference)
_AWG_CMIL = {0:105600,2:66360,4:41740,6:26240,8:16510,10:10380,12:6530,14:4110,16:2580,18:1620,20:1020}
_FUSE_STD = [5,7.5,10,15,20,25,30,40,50,60,70,80,100,125,150,175,200]

def wire_fuse(amps=15.0, length_ft=10.0, vdrop_frac=0.03, volts=12.0):
    """Pick a wire gauge (3% drop round-trip) and a fuse for a DC automotive circuit.
    cmil = 2*L*I*10.75 / Vdrop  (10.75 = copper ρ in ohm·cmil/ft)."""
    vdrop = volts * vdrop_frac
    cmil = (2.0 * length_ft * amps * 10.75) / max(0.01, vdrop)
    gauge = min((g for g,cm in _AWG_CMIL.items() if cm >= cmil), default=0,
                key=lambda g: _AWG_CMIL[g])
    fuse = next((f for f in _FUSE_STD if f >= amps*1.4), _FUSE_STD[-1])
    return {"load_amps": amps, "run_ft": length_ft, "min_AWG": gauge,
            "fuse_A": fuse,
            "note": f"{amps}A over {length_ft}ft → ≥{gauge} AWG for {int(vdrop_frac*100)}% drop; {fuse}A fuse "
                    f"(1.4× load). Typical loads: fuel pump ~12A, each fan ~25-40A, coils/injectors ~1-5A."}


if __name__ == "__main__":
    import json
    print("radiator :", json.dumps(radiator(311)))
    print("injectors:", json.dumps(injectors(311)))
    print("fuelpump :", json.dumps(fuel_pump(311)))
    print("airflow  :", json.dumps(airflow()))
    print("cruiseRPM:", json.dumps(cruise_rpm()))
    print("mpg_live :", json.dumps(mpg_live(6.0, 14.7, 70)))
    print("mpg_est  :", json.dumps(mpg_cruise_estimate()))
    print("leangain :", json.dumps(lean_cruise_gain()))
