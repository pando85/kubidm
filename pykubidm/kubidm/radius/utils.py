""" class utils """

from typing import Optional
import logging

from .. import KubidmClient
from ..types import RadiusTokenGroup
from ..utils import getenv_compat

CONFIG_FILE_ENV = "KUBIDM_CONFIG_FILE"


def config_file_from_env() -> str:
    """returns the config file path from KUBIDM_CONFIG_FILE (or the legacy KANIDM_CONFIG_FILE)

    raises KeyError if neither is set"""
    config_file = getenv_compat(CONFIG_FILE_ENV)
    if config_file is None:
        raise KeyError(CONFIG_FILE_ENV)
    return config_file


def check_vlan(
    acc: int,
    group: RadiusTokenGroup,
    kubidm_client: Optional[KubidmClient] = None,
    kanidm_client: Optional[KubidmClient] = None,
) -> int:
    """checks if a vlan is in the config,

    acc is the default vlan

    `kanidm_client` is the upstream Kanidm name of `kubidm_client`, kept for compatibility.
    """
    logging.debug("acc=%s", acc)
    if kubidm_client is None:
        kubidm_client = kanidm_client
    if kubidm_client is None:
        config_file = getenv_compat(CONFIG_FILE_ENV)
        if config_file is not None:
            kubidm_client = KubidmClient(config_file=config_file)
        else:
            raise ValueError("Need to pass this a kubidm_client")

    for radius_group in kubidm_client.config.radius_groups:
        logging.debug(
            "Checking vlan group '%s' against user group %s",
            radius_group.spn,
            group.spn,
        )
        if radius_group.spn == group.spn:
            logging.info("returning new vlan: %s", radius_group.vlan)
            return radius_group.vlan
    logging.debug("returning already set vlan: %s", acc)
    return acc
